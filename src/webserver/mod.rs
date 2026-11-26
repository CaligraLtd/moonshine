use std::{
	collections::HashMap,
	convert::Infallible,
	net::{IpAddr, SocketAddr, ToSocketAddrs},
	path::PathBuf,
	sync::Arc,
	time::Duration,
};

use async_shutdown::ShutdownManager;
use http_body_util::Full;
use hyper::{
	Method, Request, Response, StatusCode,
	body::Bytes,
	header::{self, HeaderValue},
	service::service_fn,
};
use hyper_util::rt::{TokioTimer, tokio::TokioIo};
use network_interface::NetworkInterfaceConfig;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use socket2::{Domain, Protocol, Socket, Type};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

use crate::{
	ShutdownReason,
	clients::ClientManager,
	session::{
		APP_LAUNCH_HTTP_TIMEOUT_SECS, SessionContext, SessionKeyData, SessionKeys,
		application::ApplicationConfig,
		manager::{LaunchSessionError, ResumeSessionError, SessionManager},
	},
	tls::TlsAcceptor,
	unmap_v4_mapped,
};

use self::pairing::handle_pair_request;

use super::session::stream::audio::AudioChannels;

mod pairing;

/// Configuration for the embedded webserver.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct WebserverConfig {
	/// Port of the webserver.
	pub port: u16,

	/// Port of the HTTPS webserver.
	pub port_https: u16,

	/// Whether to allow new clients to pair.
	#[serde(default = "default_enable_pairing")]
	pub enable_pairing: bool,

	/// Path to the certificate for SSL encryption.
	pub certificate: PathBuf,

	/// Path to the private key for SSL encryption.
	pub private_key: PathBuf,
}

fn default_enable_pairing() -> bool {
	true
}

impl Default for WebserverConfig {
	fn default() -> Self {
		Self {
			port: 47989,
			port_https: 47984,
			enable_pairing: default_enable_pairing(),
			certificate: "$HOME/.config/moonshine/cert.pem".into(),
			private_key: "$HOME/.config/moonshine/key.pem".into(),
		}
	}
}

// The negative fourth value is to indicate that we are following the protocol introduced with Sunshine.
/// `ServerCodecModeSupport` bit for HEVC Main, matching Sunshine.
const SCM_HEVC_MAIN: u32 = 0x100;

const SERVERINFO_APP_VERSION: &str = "7.1.431.-1";
const SERVERINFO_GFE_VERSION: &str = "3.23.0.74";
const MAX_CONCURRENT_HTTP_CONNECTIONS: usize = 64;
const TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
const HTTP_HEADER_READ_TIMEOUT: Duration = Duration::from_secs(10);
const ACCEPT_ERROR_BACKOFF: Duration = Duration::from_millis(50);

#[derive(Clone)]
pub struct Webserver {
	name: String,
	rtsp_port: u16,
	webserver_config: WebserverConfig,
	applications: Vec<ApplicationConfig>,
	unique_id: String,
	client_manager: ClientManager,
	session_manager: SessionManager,
	server_certs: String,
	supported_codecs: u32,
	hdr_supported: bool,
	shutdown: ShutdownManager<ShutdownReason>,
}

impl Webserver {
	#[allow(clippy::result_unit_err)]
	#[allow(clippy::too_many_arguments)]
	pub fn new(
		name: String,
		address: String,
		rtsp_port: u16,
		webserver_config: WebserverConfig,
		applications: Vec<ApplicationConfig>,
		supported_codecs: u32,
		hdr_supported: bool,
		unique_id: String,
		// Passing certificate content as string.
		server_certs: String,
		client_manager: ClientManager,
		session_manager: SessionManager,
		shutdown: ShutdownManager<ShutdownReason>,
	) -> Result<Self, ()> {
		let server = Self {
			name,
			rtsp_port,
			webserver_config,
			applications,
			unique_id,
			client_manager,
			session_manager,
			server_certs,
			supported_codecs,
			hdr_supported,
			shutdown: shutdown.clone(),
		};

		// Run HTTP webserver.
		let http_address = (address.as_str(), server.webserver_config.port)
			.to_socket_addrs()
			.map_err(|e| {
				tracing::error!(
					"Failed to resolve address '{}' port {}: {e}",
					address,
					server.webserver_config.port
				)
			})?
			.next()
			.ok_or_else(|| {
				tracing::error!(
					"Failed to resolve address '{}' port {}",
					address,
					server.webserver_config.port
				)
			})?;

		let http_listener = bind_listener(http_address)
			.map_err(|e| tracing::error!("Failed to bind to address {http_address}: {e}"))?;

		// Run HTTPS webserver.
		let https_address = (address.as_str(), server.webserver_config.port_https)
			.to_socket_addrs()
			.map_err(|e| {
				tracing::error!(
					"Failed to resolve address '{}' port {}: {e}",
					address,
					server.webserver_config.port_https
				)
			})?
			.next()
			.ok_or_else(|| {
				tracing::error!(
					"Failed to resolve address '{}' port {}",
					address,
					server.webserver_config.port_https
				)
			})?;
		let https_listener = bind_listener(https_address)
			.map_err(|e| tracing::error!("Failed to bind to address '{:?}': {e}", https_address))?;
		let acceptor = Arc::new(TlsAcceptor::from_config(
			server.webserver_config.certificate.clone(),
			server.webserver_config.private_key.clone(),
		)?);

		let http_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
		tokio::spawn({
			let server = server.clone();
			let shutdown = shutdown.clone();

			async move {
				let server = server.clone();
				let _ = shutdown
					.wrap_cancel(
						shutdown.wrap_trigger_shutdown(ShutdownReason::HttpShutdown, async move {
							tracing::debug!("HTTP server listening for connections on {http_address}");
							loop {
								let (connection, address) = match http_listener.accept().await {
									Ok(accepted) => accepted,
									Err(e) => {
										tracing::warn!("Failed to accept HTTP connection: {e}");
										tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
										continue;
									},
								};
								tracing::trace!("Accepted connection from {address}.");

								let Ok(permit) = http_permits.clone().try_acquire_owned() else {
									tracing::warn!(
										"Dropping HTTP connection from {address}: too many concurrent connections."
									);
									continue;
								};

								let address = connection.local_addr().ok().map(unmap_v4_mapped);
								let mac_address = if let Some(address) = address {
									get_mac_address(address.ip()).unwrap_or(None)
								} else {
									None
								};

								let io = TokioIo::new(connection);

								tokio::spawn({
									let server = server.clone();
									let shutdown = server.shutdown.clone();
									async move {
										let _permit = permit;
										let _ = shutdown
											.wrap_cancel(async move {
												let _ = hyper::server::conn::http1::Builder::new()
													.timer(TokioTimer::new())
													.header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
													.keep_alive(false)
													.serve_connection(
														io,
														service_fn(|request| {
															server.serve(
																request,
																address,
																mac_address.clone(),
																false,
																None,
																None,
															)
														}),
													)
													.await;
											})
											.await;
									}
								});
							}

							// Is there another way to define the return type of this function?
							#[allow(unreachable_code)]
							Ok::<(), ()>(())
						}),
					)
					.await;

				tracing::debug!("HTTP server shutting down.");
			}
		});

		let https_permits = Arc::new(Semaphore::new(MAX_CONCURRENT_HTTP_CONNECTIONS));
		tokio::spawn({
			let server = server.clone();
			async move {
				let _ = shutdown
					.wrap_cancel(
						shutdown.wrap_trigger_shutdown(ShutdownReason::HttpsShutdown, async move {
							tracing::debug!("HTTPS server listening for connections on {https_address}");
							loop {
								let (connection, address) = match https_listener.accept().await {
									Ok(accepted) => accepted,
									Err(e) => {
										tracing::warn!("Failed to accept HTTPS connection: {e}");
										tokio::time::sleep(ACCEPT_ERROR_BACKOFF).await;
										continue;
									},
								};
								tracing::trace!("Accepted TLS connection from {address}.");

								let Ok(permit) = https_permits.clone().try_acquire_owned() else {
									tracing::warn!(
										"Dropping HTTPS connection from {address}: too many concurrent connections."
									);
									continue;
								};

								let peer_address = Some(unmap_v4_mapped(address));
								let local_address = connection.local_addr().ok().map(unmap_v4_mapped);
								let mac_address = if let Some(address) = local_address {
									get_mac_address(address.ip()).unwrap_or(None)
								} else {
									None
								};

								tokio::spawn({
									let server = server.clone();
									let shutdown = server.shutdown.clone();
									let acceptor = acceptor.clone();
									async move {
										let _permit = permit;
										let _ = shutdown
											.wrap_cancel(async move {
												let connection = match tokio::time::timeout(
													TLS_HANDSHAKE_TIMEOUT,
													acceptor.accept(connection),
												)
												.await
												{
													Ok(Ok(connection)) => connection,
													Ok(Err(())) => return,
													Err(_) => {
														tracing::warn!("TLS handshake timed out from {address}.");
														return;
													},
												};

												// Extract peer certificate fingerprint from TLS connection for mTLS verification.
												let peer_cert_fingerprint = connection
													.get_ref()
													.1
													.peer_certificates()
													.and_then(|certs| certs.first())
													.map(|cert| hex::encode(Sha256::digest(cert.as_ref())));

												let io = TokioIo::new(connection);

												let _ = hyper::server::conn::http1::Builder::new()
													.timer(TokioTimer::new())
													.header_read_timeout(HTTP_HEADER_READ_TIMEOUT)
													.keep_alive(false)
													.serve_connection(
														io,
														service_fn(|request| {
															server.serve(
																request,
																local_address,
																mac_address.clone(),
																true,
																peer_cert_fingerprint.clone(),
																peer_address,
															)
														}),
													)
													.await;
											})
											.await;
									}
								});
							}

							// Is there another way to define the return type of this function?
							#[allow(unreachable_code)]
							Ok::<(), ()>(())
						}),
					)
					.await;

				tracing::debug!("HTTPS server shutting down.");
			}
		});

		Ok(server)
	}

	async fn serve(
		&self,
		request: Request<hyper::body::Incoming>,
		local_address: Option<SocketAddr>,
		mac_address: Option<String>,
		https: bool,
		peer_cert_fingerprint: Option<String>,
		peer_address: Option<SocketAddr>,
	) -> Result<Response<Full<Bytes>>, Infallible> {
		let params = request.uri().query().map(parse_query).unwrap_or_default();

		tracing::debug!("Received {} request for {}.", request.method(), request.uri().path());

		let response = if https {
			match (request.method(), request.uri().path()) {
				(&Method::GET, "/serverinfo") => {
					self.server_info(local_address, mac_address, https, peer_cert_fingerprint.as_deref())
						.await
				},
				(&Method::GET, "/applist") => {
					if let Some(resp) = self.verify_paired_client(&peer_cert_fingerprint) {
						return Ok(resp);
					}
					self.app_list()
				},
				(&Method::GET, "/pair") => {
					if !self.webserver_config.enable_pairing {
						tracing::warn!("Pairing is disabled in configuration.");
						return Ok(bad_request("Pairing is disabled.".to_string()));
					}
					handle_pair_request(
						request,
						params,
						local_address,
						&self.server_certs,
						&self.client_manager,
						self.webserver_config.port,
						&self.shutdown,
					)
					.await
				},
				(&Method::GET, "/unpair") => self.unpair(params).await,
				(&Method::GET, "/launch") => {
					if let Some(resp) = self.verify_paired_client(&peer_cert_fingerprint) {
						return Ok(resp);
					}
					self.launch(params, local_address, peer_address).await
				},
				(&Method::GET, "/resume") => {
					if let Some(resp) = self.verify_paired_client(&peer_cert_fingerprint) {
						return Ok(resp);
					}
					self.resume(params, local_address, peer_address).await
				},
				(&Method::GET, "/cancel") => {
					if let Some(resp) = self.verify_paired_client(&peer_cert_fingerprint) {
						return Ok(resp);
					}
					self.cancel().await
				},
				(method, uri) => {
					tracing::warn!("Unhandled {method} request with URI '{uri}'");
					not_found()
				},
			}
		} else {
			match (request.method(), request.uri().path()) {
				(&Method::GET, "/serverinfo") => self.server_info(local_address, mac_address, https, None).await,
				(&Method::GET, "/pair") => {
					if !self.webserver_config.enable_pairing {
						tracing::warn!("Pairing is disabled in configuration.");
						return Ok(bad_request("Pairing is disabled.".to_string()));
					}
					handle_pair_request(
						request,
						params,
						local_address,
						&self.server_certs,
						&self.client_manager,
						self.webserver_config.port,
						&self.shutdown,
					)
					.await
				},
				(&Method::GET, "/unpair") => self.unpair(params).await,
				(method, uri) => {
					tracing::warn!("Unhandled {method} request with URI '{uri}'");
					not_found()
				},
			}
		};

		Ok(response)
	}

	fn app_list(&self) -> Response<Full<Bytes>> {
		let mut response = "<root status_code=\"200\">".to_string();
		for application in self.applications.iter() {
			response += "<App>";

			let hdr_supported = u8::from(self.hdr_supported);
			response += format!("<IsHdrSupported>{hdr_supported}</IsHdrSupported>").as_ref();
			response += format!("<AppTitle>{}</AppTitle>", escape_xml(&application.title)).as_ref();
			response += format!("<ID>{}</ID>", application.id()).as_ref();

			response += "</App>";
		}

		response += "</root>";

		let mut response = Response::new(Full::new(Bytes::from(response)));
		response
			.headers_mut()
			.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
		response
	}

	async fn server_info(
		&self,
		local_address: Option<SocketAddr>,
		mac_address: Option<String>,
		https: bool,
		peer_cert_fingerprint: Option<&str>,
	) -> Response<Full<Bytes>> {
		let session_context = match self.session_manager.get_session_context().await {
			Ok(session_context) => session_context,
			Err(()) => {
				let message = "Failed to get session context".to_string();
				tracing::warn!("{message}");
				return bad_request(message);
			},
		};

		// Only report paired on HTTPS when the client's mTLS certificate is paired.
		let paired = if https {
			match peer_cert_fingerprint {
				Some(fingerprint) if self.client_manager.is_cert_paired(fingerprint).unwrap_or(false) => "1",
				_ => "0",
			}
		} else {
			"0"
		};

		let local_ip = local_address.map(|addr| addr.ip().to_string()).unwrap_or_default();

		// TODO: Check the use of some of these values, we leave most of them blank and Moonlight doesn't care.
		let mut response = "<root status_code=\"200\">".to_string();
		response += &format!("<hostname>{}</hostname>", escape_xml(&self.name));
		response += &format!("<appversion>{}</appversion>", SERVERINFO_APP_VERSION);
		response += &format!("<GfeVersion>{}</GfeVersion>", SERVERINFO_GFE_VERSION);
		response += &format!("<uniqueid>{}</uniqueid>", self.unique_id);
		response += &format!("<HttpsPort>{}</HttpsPort>", self.webserver_config.port_https);
		response += &format!("<ExternalPort>{}</ExternalPort>", self.webserver_config.port);
		response += &format!("<mac>{}</mac>", mac_address.unwrap_or("".to_string()));
		// Moonlight reads a nonzero value here as HEVC support, whatever the codec
		// bits say; Apple clients then ask for HEVC, which this host cannot encode.
		let hevc_luma_pixels = if self.supported_codecs & SCM_HEVC_MAIN != 0 {
			1869449984
		} else {
			0
		};
		response += &format!("<MaxLumaPixelsHEVC>{hevc_luma_pixels}</MaxLumaPixelsHEVC>");
		response += &format!("<LocalIP>{}</LocalIP>", escape_xml(local_ip));
		let server_codec_mode_support = self.supported_codecs;
		response += &format!(
			"<ServerCodecModeSupport>{}</ServerCodecModeSupport>",
			server_codec_mode_support
		);
		response += "<SupportedDisplayMode></SupportedDisplayMode>";
		response += &format!("<PairStatus>{paired}</PairStatus>");
		response += &format!(
			"<currentgame>{}</currentgame>",
			session_context.clone().map(|s| s.application_id).unwrap_or(0)
		);
		response += &format!(
			"<state>{}</state>",
			session_context
				.map(|_| "MOONSHINE_SERVER_BUSY")
				.unwrap_or("MOONSHINE_SERVER_FREE")
		);
		response += "</root>";

		let mut response = Response::new(Full::new(Bytes::from(response)));
		response
			.headers_mut()
			.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
		response
	}

	async fn unpair(&self, _params: HashMap<String, String>) -> Response<Full<Bytes>> {
		let xml = r#"<root status_code="200"/>"#;
		let mut response = Response::new(Full::new(Bytes::from(xml)));
		response
			.headers_mut()
			.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
		response
	}

	async fn launch(
		&self,
		mut params: HashMap<String, String>,
		local_address: Option<SocketAddr>,
		peer_address: Option<SocketAddr>,
	) -> Response<Full<Bytes>> {
		if let Some(message) = self.session_manager.launch_refusal() {
			tracing::info!(target: "composer::moonlight", "moonlight: refused a launch request: {message}");
			return xml_error(503, &message);
		}
		let application_id = match params.remove("appid") {
			Some(application_id) => application_id,
			None => {
				let message = format!("Expected 'appid' in launch request, got {:?}.", params.keys());
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let application_id: i32 = match application_id.parse() {
			Ok(application_id) => application_id,
			Err(e) => {
				let message = format!("Failed to parse application ID: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		let mode = match params.remove("mode") {
			Some(mode) => mode,
			None => {
				let message = format!("Expected 'mode' in launch request, got {:?}.", params.keys());
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let mode_parts: Vec<&str> = mode.split('x').collect();
		if mode_parts.len() != 3 {
			let message = format!("Expected mode in format WxHxR, but got '{mode}'.");
			tracing::warn!("{message}");
			return xml_error(400, &message);
		}
		let width: u32 = match mode_parts[0].parse() {
			Ok(width) => width,
			Err(e) => {
				let message = format!("Failed to parse width: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let height: u32 = match mode_parts[1].parse() {
			Ok(height) => height,
			Err(e) => {
				let message = format!("Failed to parse height: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let refresh_rate: u32 = match mode_parts[2].parse() {
			Ok(refresh_rate) => refresh_rate,
			Err(e) => {
				let message = format!("Failed to parse refresh rate: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		let remote_input_key = match params.remove("rikey") {
			Some(remote_input_key) => remote_input_key,
			None => {
				let message = format!("Expected 'rikey' in launch request, got {:?}.", params.keys());
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let remote_input_key = match hex::decode(remote_input_key) {
			Ok(remote_input_key) if remote_input_key.len() == 16 => remote_input_key,
			Ok(remote_input_key) => {
				let message = format!(
					"Expected 16-byte remote input key, got {} bytes.",
					remote_input_key.len()
				);
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
			Err(e) => {
				let message = format!("Failed to decode remote input key: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		let remote_input_key_id: String = match params.remove("rikeyid") {
			Some(remote_input_key_id) => remote_input_key_id,
			None => {
				let message = format!("Expected 'rikey_id' in launch request, got {:?}.", params.keys());
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let remote_input_key_id: i64 = match remote_input_key_id.parse() {
			Ok(remote_input_key_id) => remote_input_key_id,
			Err(e) => {
				let message =
					format!("Couldn't parse 'rikey_id' in launch request, got '{remote_input_key_id}' with error: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		// TODO: localAudioPlayMode (host_audio) is not yet supported with the
		// per-session PulseServer approach.

		let surround_audio_info: u32 = params
			.remove("surroundAudioInfo")
			.and_then(|s| s.parse().ok())
			.unwrap_or(196610); // Default: stereo (0x30002)
		let audio_channels = AudioChannels::from((surround_audio_info & 0xFFFF) as u8);
		let audio_channel_mask = surround_audio_info >> 16;

		let hdr_mode: u32 = params.remove("hdrMode").and_then(|s| s.parse().ok()).unwrap_or(0);
		let hdr = hdr_mode != 0;

		let application = match self.applications.iter().find(|&a| a.id() == application_id) {
			Some(application) => application,
			None => {
				let message = format!("Couldn't find application with ID {}.", application_id);
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		match self
			.session_manager
			.launch_new_session(
				SessionContext {
					application: application.clone(),
					application_id,
					resolution: (width, height),
					refresh_rate,
					keys: SessionKeys::new(remote_input_key, remote_input_key_id),
					audio_channels,
					audio_channel_mask,
					hdr,
				},
				peer_address,
				std::time::Duration::from_secs(APP_LAUNCH_HTTP_TIMEOUT_SECS),
			)
			.await
		{
			Ok(()) => {},
			Err(LaunchSessionError::Initialize) => {
				return xml_error(400, "Failed to start session");
			},
			Err(LaunchSessionError::Launch) => {
				return xml_error(
					503,
					"Application failed to start (check Moonshine logs for more information).",
				);
			},
		}

		let mut response = "<root status_code=\"200\">".to_string();
		response += "<gamesession>1</gamesession>";
		if let Some(addr) = local_address {
			response += &format!(
				"<sessionUrl0>rtsp://{}:{}</sessionUrl0>",
				rtsp_host(addr.ip()),
				self.rtsp_port
			);
		}
		response += "</root>";

		let mut response = Response::new(Full::new(Bytes::from(response)));
		response
			.headers_mut()
			.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));

		response
	}

	async fn resume(
		&self,
		mut params: HashMap<String, String>,
		local_address: Option<SocketAddr>,
		peer_address: Option<SocketAddr>,
	) -> Response<Full<Bytes>> {
		if let Some(message) = self.session_manager.launch_refusal() {
			tracing::info!(target: "composer::moonlight", "moonlight: refused a resume request: {message}");
			return xml_error(503, &message);
		}
		let remote_input_key = match params.remove("rikey") {
			Some(remote_input_key) => remote_input_key,
			None => {
				let message = format!("Expected 'rikey' in resume request, got {:?}.", params.keys());
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let remote_input_key = match hex::decode(remote_input_key) {
			Ok(remote_input_key) if remote_input_key.len() == 16 => remote_input_key,
			Ok(remote_input_key) => {
				let message = format!(
					"Expected 16-byte remote input key, got {} bytes.",
					remote_input_key.len()
				);
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
			Err(e) => {
				let message = format!("Failed to decode remote input key: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		let remote_input_key_id: String = match params.remove("rikeyid") {
			Some(remote_input_key_id) => remote_input_key_id,
			None => {
				let message = format!("Expected 'rikey_id' in resume request, got {:?}.", params.keys());
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};
		let remote_input_key_id: i64 = match remote_input_key_id.parse() {
			Ok(remote_input_key_id) => remote_input_key_id,
			Err(e) => {
				let message =
					format!("Couldn't parse 'rikey_id' in resume request, got '{remote_input_key_id}' with error: {e}");
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
		};

		match self
			.session_manager
			.resume_session(
				SessionKeyData {
					remote_input_key,
					remote_input_key_id,
				},
				peer_address,
			)
			.await
		{
			Ok(()) => {},
			Err(ResumeSessionError::UpdateKeys) => {
				let message = "Failed to update session keys".to_string();
				tracing::warn!("{message}");
				return xml_error(400, &message);
			},
			Err(ResumeSessionError::Preempt) => {
				let message = "Failed to take over the session".to_string();
				tracing::warn!("{message}");
				return xml_error(503, &message);
			},
		}

		let mut response = "<root status_code=\"200\">".to_string();
		if let Some(addr) = local_address {
			response += &format!(
				"<sessionUrl0>rtsp://{}:{}</sessionUrl0>",
				rtsp_host(addr.ip()),
				self.rtsp_port
			);
		}
		response += "<resume>1</resume>";
		response += "</root>";

		let mut response = Response::new(Full::new(Bytes::from(response)));
		response
			.headers_mut()
			.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));

		response
	}

	async fn cancel(&self) -> Response<Full<Bytes>> {
		if self.session_manager.stop_session().await.is_err() {
			let message = "Failed to stop session".to_string();
			tracing::warn!("{message}");
			return bad_request(message);
		}

		let mut response = "<root status_code=\"200\">".to_string();
		response += "<cancel>1</cancel>";
		response += "</root>";

		let mut response = Response::new(Full::new(Bytes::from(response)));
		response
			.headers_mut()
			.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
		response
	}

	/// Verify that the connecting client has presented a TLS certificate
	/// that belongs to a paired client. Returns `None` if authorized,
	/// or `Some(response)` with a 401 response if not.
	fn verify_paired_client(&self, peer_cert_fingerprint: &Option<String>) -> Option<Response<Full<Bytes>>> {
		match peer_cert_fingerprint {
			Some(fingerprint) => match self.client_manager.is_cert_paired(fingerprint) {
				Ok(true) => None,
				Ok(false) => {
					tracing::warn!("Client certificate not recognized (fingerprint: {fingerprint})");
					Some(unauthorized("Client certificate is not from a paired client."))
				},
				Err(()) => Some(bad_request("Failed to verify client certificate.".to_string())),
			},
			None => {
				tracing::warn!("No client certificate provided for protected endpoint.");
				Some(unauthorized("No client certificate provided."))
			},
		}
	}
}

/// Bind a TCP listener for the webserver. When the address is IPv6 we disable
/// `IPV6_V6ONLY` so the single socket also accepts IPv4-mapped connections. This
/// lets clients reach us over whichever family mDNS advertised (avahi publishes
/// both an A and AAAA record), avoiding the "online/offline" flip-flop that
/// happens when one family has no listener.
fn bind_listener(address: SocketAddr) -> std::io::Result<TcpListener> {
	let socket = Socket::new(Domain::for_address(address), Type::STREAM, Some(Protocol::TCP))?;
	if address.is_ipv6() {
		socket.set_only_v6(false)?;
	}
	socket.set_reuse_address(true)?;
	socket.bind(&address.into())?;
	socket.listen(1024)?;
	socket.set_nonblocking(true)?;
	TcpListener::from_std(socket.into())
}

/// Format an IP address for use as the host part of an RTSP URL. IPv6 addresses
/// must be wrapped in brackets (`rtsp://[::1]:48010`) to be a valid URL.
fn rtsp_host(ip: IpAddr) -> String {
	match ip {
		IpAddr::V4(v4) => v4.to_string(),
		IpAddr::V6(v6) => format!("[{v6}]"),
	}
}

fn bad_request(message: String) -> Response<Full<Bytes>> {
	Response::builder()
		.status(StatusCode::BAD_REQUEST)
		.body(Full::new(Bytes::from(message)))
		.unwrap()
}

fn xml_error(status_code: u16, message: &str) -> Response<Full<Bytes>> {
	// Always return HTTP 200 so that Moonlight (Qt) reads the response body.
	// Qt treats HTTP 4xx/5xx as network errors and never reads the body,
	// so the XML error would be invisible to the client.
	// The actual status code is embedded in the XML body for Moonlight to parse.
	let body = format!(
		"<root status_code=\"{status_code}\" status_message=\"{}\"></root>",
		escape_xml(message)
	);
	match Response::builder()
		.status(StatusCode::OK)
		.body(Full::new(Bytes::from(body)))
	{
		Ok(mut response) => {
			response
				.headers_mut()
				.insert(header::CONTENT_TYPE, HeaderValue::from_static("application/xml"));
			response
		},
		Err(e) => {
			tracing::error!("Failed to build error response: {e}");
			bad_request("Failed to build error response.".to_string())
		},
	}
}

fn unauthorized(message: &str) -> Response<Full<Bytes>> {
	Response::builder()
		.status(StatusCode::UNAUTHORIZED)
		.body(Full::new(Bytes::from(message.to_string())))
		.unwrap()
}

fn not_found() -> Response<Full<Bytes>> {
	Response::builder()
		.status(StatusCode::NOT_FOUND)
		.body(Full::new(Bytes::from("NOT FOUND")))
		.unwrap()
}

fn get_mac_address(address: IpAddr) -> Result<Option<String>, ()> {
	let interfaces = network_interface::NetworkInterface::show()
		.map_err(|e| tracing::warn!("Failed to retrieve network interfaces: {e}"))?;

	for interface in interfaces {
		for interface_address in interface.addr {
			if interface_address.ip() == address {
				tracing::debug!(
					"Found MAC address for address {:?}: {:?}",
					address,
					interface.mac_addr.as_ref().unwrap_or(&"None".to_string())
				);
				return Ok(interface.mac_addr);
			}
		}
	}

	tracing::warn!("No interface found matching address {:?}", address);
	Ok(None)
}

fn escape_xml(input: impl AsRef<str>) -> String {
	input
		.as_ref()
		.replace("&", "&amp;")
		.replace("<", "&lt;")
		.replace(">", "&gt;")
		.replace("\"", "&quot;")
		.replace("'", "&apos;")
}

/// Percent-decoded `key=value&...` pairs. Upstream used `url::form_urlencoded`.
fn parse_query(query: &str) -> HashMap<String, String> {
	query
		.split('&')
		.filter(|pair| !pair.is_empty())
		.filter_map(|pair| {
			let (key, value) = pair.split_once('=')?;
			Some((percent_decode(key), percent_decode(value)))
		})
		.collect()
}

fn percent_decode(value: &str) -> String {
	let bytes = value.as_bytes();
	let mut out = Vec::with_capacity(bytes.len());
	let mut index = 0;
	while index < bytes.len() {
		match bytes[index] {
			b'+' => {
				out.push(b' ');
				index += 1;
			},
			b'%' if index + 2 < bytes.len() => match u8::from_str_radix(&value[index + 1..index + 3], 16) {
				Ok(byte) => {
					out.push(byte);
					index += 3;
				},
				Err(_) => {
					out.push(bytes[index]);
					index += 1;
				},
			},
			byte => {
				out.push(byte);
				index += 1;
			},
		}
	}
	String::from_utf8_lossy(&out).into_owned()
}
