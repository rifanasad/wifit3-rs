//! Pure-Python IPv4/ARP/UDP/DHCP/DNS/TCP/HTTP for the portal twin's data path.
//!
//! No 802.11, no async, no sockets: every entry point is bytes-in / bytes-out over the
//! LLC/SNAP payload the responder lifts off an unprotected data frame. That keeps the
//! whole data path testable off-air.

pub mod arp;
pub mod captive;
pub mod dhcp;
pub mod dns;
pub mod http;
pub mod ip;
pub mod tcp;
pub mod udp;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::portal::templates::PortalTemplates;

use arp::*;
use captive::*;
use dhcp::*;
use dns::*;
use http::*;
use ip::*;
use tcp::*;
use udp::*;

const ETHERTYPE_ARP: u16 = 0x0806;
const ETHERTYPE_IP: u16 = 0x0800;
const BROADCAST_IP: [u8; 4] = [255, 255, 255, 255];

/// LLC/SNAP prefix for IPv4 / ARP inside an unprotected 802.11 data frame.
pub const LLC_SNAP: &[u8] = b"\xaa\xaa\x03\x00\x00\x00";
pub const LLC_SNAP_PREFIX: &[u8] = b"\xaa\xaa\x03";

static ISN_COUNTER: AtomicU32 = AtomicU32::new(0x1000);

/// The netstack's PSK hook: `(client_mac, psk)` → verdict (verified / wrong / no
/// handshake to judge against). The baseline's `psk_handler` callable.
pub type PskHandler = Box<dyn Fn([u8; 6], &str) -> Option<bool> + Send>;
/// Renders the portal's index page (the baseline's `render_index`).
pub type RenderIndex = Box<dyn Fn() -> Vec<u8> + Send>;
/// Renders the portal's result page for a verdict (the baseline's `render_result`).
pub type RenderResult = Box<dyn Fn(Option<bool>) -> Vec<u8> + Send>;

/// One response the responder must wrap: an ethertype, the payload, and whether the
/// link-layer destination should be broadcast.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reply {
    pub ethertype: u16,
    pub payload: Vec<u8>,
    pub broadcast: bool,
}

impl Reply {
    pub fn new(ethertype: u16, payload: Vec<u8>, broadcast: bool) -> Self {
        Self { ethertype, payload, broadcast }
    }
}

/// One client TCP connection, server side.
/// State machine: SYN_RECEIVED -> ESTABLISHED -> CLOSED.
#[derive(Debug, Clone)]
pub struct TcpConn {
    pub client_ip: [u8; 4],
    pub client_port: u16,
    pub isn: u32,
    pub rcv_nxt: u32,
    pub snd_nxt: u32,
    pub state: u8,
    pub recv_buf: Vec<u8>,
    pub last_segment: Option<Vec<u8>>,
}

impl TcpConn {
    const SYN_RECEIVED: u8 = 1;
    const ESTABLISHED: u8 = 2;
    const CLOSED: u8 = 3;

    pub fn new(client_ip: [u8; 4], client_port: u16) -> Self {
        let isn = ISN_COUNTER.fetch_add(0x1000, Ordering::Relaxed);
        Self {
            client_ip,
            client_port,
            isn,
            rcv_nxt: 0,
            snd_nxt: isn,
            state: 0,
            recv_buf: Vec::new(),
            last_segment: None,
        }
    }
}

/// Per-client state tracked by the netstack.
#[derive(Debug, Clone)]
pub struct ClientState {
    pub mac: [u8; 6],
    pub ip: Option<[u8; 4]>,
    pub known_ip: Option<[u8; 4]>,
    pub tcp: BTreeMap<u16, TcpConn>,
}

impl ClientState {
    pub fn new(mac: [u8; 6]) -> Self {
        Self { mac, ip: None, known_ip: None, tcp: BTreeMap::new() }
    }
}

/// The twin's whole data path for every associated client: ARP, DHCP, DNS, HTTP.
///
/// `on_packet` takes the LLC/SNAP payload lifted off one client's data frame and returns
/// the `Reply` to send back (or `None`). `psk_handler` fires when a client submits the
/// portal form.
pub struct PortalNet {
    pub twin_ip: [u8; 4],
    pub twin_mac: [u8; 6],
    pub netmask: [u8; 4],
    pub router: [u8; 4],
    pub dns: [u8; 4],
    pool: (u8, u8),
    lease_s: u32,
    http_port: u16,
    psk_handler: Option<PskHandler>,
    render_index: RenderIndex,
    render_result: RenderResult,
    redirect_url: String,
    clients: BTreeMap<[u8; 6], ClientState>,
    leases: BTreeMap<[u8; 4], ([u8; 6], u64)>,
    mac_ip: BTreeMap<[u8; 6], [u8; 4]>,
    offered: BTreeMap<[u8; 6], [u8; 4]>,
    declined: BTreeMap<[u8; 4], ()>,
    ident: u16,
    pub psk_submissions: u64,
}

impl PortalNet {
    // The baseline's __init__ keyword surface is exactly these values.
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        twin_ip: [u8; 4],
        twin_mac: [u8; 6],
        netmask: [u8; 4],
        pool: (u8, u8),
        lease_s: u32,
        http_port: u16,
        psk_handler: Option<PskHandler>,
        render_index: Option<RenderIndex>,
        render_result: Option<RenderResult>,
        redirect_url: String,
        templates: Option<PortalTemplates>,
    ) -> Self {
        let templates =
            templates.unwrap_or_else(|| PortalTemplates::new(std::path::PathBuf::from("/tmp")));
        let render_index = render_index.unwrap_or_else(|| {
            let t = templates.clone();
            Box::new(move || t.index())
        });
        let render_result = render_result.unwrap_or_else(|| {
            let t = templates.clone();
            Box::new(move |v| t.result(v))
        });
        Self {
            twin_ip,
            twin_mac,
            netmask,
            router: twin_ip,
            dns: twin_ip,
            pool,
            lease_s,
            http_port,
            psk_handler,
            render_index,
            render_result,
            redirect_url,
            clients: BTreeMap::new(),
            leases: BTreeMap::new(),
            mac_ip: BTreeMap::new(),
            offered: BTreeMap::new(),
            declined: BTreeMap::new(),
            ident: 0,
            psk_submissions: 0,
        }
    }

    /// Entry point: parse one LLC/SNAP payload from `client_mac`, return the `Reply` to send.
    pub fn on_packet(
        &mut self,
        client_mac: [u8; 6],
        ethertype: u16,
        payload: &[u8],
    ) -> Option<Reply> {
        // Take the client state out of the map so we can borrow `self` fields freely below.
        let mut state =
            self.clients.remove(&client_mac).unwrap_or_else(|| ClientState::new(client_mac));

        let result = if ethertype == ETHERTYPE_ARP {
            self.handle_arp(&mut state, payload)
        } else if ethertype == ETHERTYPE_IP {
            let ip = parse_ipv4(payload)?;
            if !self._for_us(ip.dst) {
                None
            } else {
                if state.ip.is_none() && ip.src != [0, 0, 0, 0] {
                    state.ip = Some(ip.src);
                }
                match ip.proto {
                    ip::PROTO_UDP => {
                        let udp = parse_udp(&ip.payload)?;
                        match udp.dst_port {
                            67 | 68 => self.handle_dhcp(&mut state, &udp.payload),
                            53 => self.handle_dns(&mut state, ip.src, udp.src_port, &udp.payload),
                            _ => None,
                        }
                    }
                    ip::PROTO_TCP => {
                        let seg = parse_tcp(&ip.payload)?;
                        if seg.dst_port != self.http_port {
                            None
                        } else {
                            self.handle_tcp(&mut state, ip.src, seg)
                        }
                    }
                    _ => None,
                }
            }
        } else {
            None
        };

        self.clients.insert(client_mac, state);
        result
    }

    /// The address currently leased to `client_mac`, or `None`.
    pub fn lease_for(&self, client_mac: &[u8; 6]) -> Option<[u8; 4]> {
        self.mac_ip.get(client_mac).copied()
    }

    fn _for_us(&self, dst: [u8; 4]) -> bool {
        dst == self.twin_ip
            || dst == BROADCAST_IP
            || dst == [self.twin_ip[0], self.twin_ip[1], self.twin_ip[2], 255]
            || (dst[0] == 224 && dst[1] == 255)
    }

    fn _now() -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
    }

    // ----- ARP ----------------------------------------------------------------

    fn handle_arp(&mut self, state: &mut ClientState, payload: &[u8]) -> Option<Reply> {
        let arp = parse_arp(payload)?;
        state.known_ip = Some(arp.sender_ip);
        if arp.oper != 1 || arp.target_ip != self.twin_ip {
            return None;
        }
        let reply = build_arp_reply(&self.twin_mac, &self.twin_ip, &arp.sender_mac, &arp.sender_ip);
        Some(Reply::new(0x0806, reply, false))
    }

    // ----- DHCP ---------------------------------------------------------------

    fn handle_dhcp(&mut self, state: &mut ClientState, payload: &[u8]) -> Option<Reply> {
        let msg = parse_dhcp(payload)?;
        if msg.op != dhcp::OP_BOOTREQUEST || msg.msg_type.is_none() {
            return None;
        }
        let mac = state.mac;
        let broadcast = msg.flags & 0x8000 != 0;
        match msg.msg_type.unwrap() {
            1 => {
                // DISCOVER
                let ip = self._allocate(mac)?;
                self.offered.insert(mac, ip);
                let body = self._dhcp_body(dhcp::DHCP_OFFER, &msg, ip);
                let wrapped = self._wrap_ip(&body, self.twin_ip, ip, broadcast);
                Some(Reply::new(0x0800, wrapped, broadcast))
            }
            3 => {
                // REQUEST
                let requested = msg
                    .requested_ip
                    .or_else(|| if msg.ciaddr != [0, 0, 0, 0] { Some(msg.ciaddr) } else { None });
                let ip = self._commit(mac, requested);
                if ip.is_none() {
                    let body = self._dhcp_body(dhcp::DHCP_NAK, &msg, [0, 0, 0, 0]);
                    let wrapped = self._wrap_ip(&body, self.twin_ip, [0, 0, 0, 0], broadcast);
                    return Some(Reply::new(0x0800, wrapped, broadcast));
                }
                let ip = ip.unwrap();
                let body = self._dhcp_body(dhcp::DHCP_ACK, &msg, ip);
                let wrapped = self._wrap_ip(&body, self.twin_ip, ip, broadcast);
                Some(Reply::new(0x0800, wrapped, broadcast))
            }
            7 => {
                // RELEASE
                self._release(mac);
                None
            }
            4 => {
                // DECLINE
                if let Some(ip) = self.mac_ip.get(&mac).copied() {
                    self.declined.insert(ip, ());
                }
                self._release(mac);
                None
            }
            8 => {
                // INFORM
                let zero = [0, 0, 0, 0];
                let yiaddr = if msg.ciaddr != zero { msg.ciaddr } else { zero };
                let body = self._dhcp_body(dhcp::DHCP_ACK, &msg, yiaddr);
                let wrapped = self._wrap_ip(&body, self.twin_ip, yiaddr, broadcast);
                Some(Reply::new(0x0800, wrapped, broadcast))
            }
            _ => None,
        }
    }

    fn _dhcp_body(&self, msg_type: u8, client: &Dhcp, yiaddr: [u8; 4]) -> Vec<u8> {
        let captive_url = portal_url(&self.twin_ip);
        build_dhcp_reply(
            msg_type,
            client,
            &yiaddr,
            &self.twin_ip,
            &self.netmask,
            &self.router,
            &self.dns,
            self.lease_s,
            captive_url.as_bytes(),
        )
    }

    fn _wrap_ip(
        &mut self,
        udp_payload: &[u8],
        src: [u8; 4],
        dst: [u8; 4],
        broadcast: bool,
    ) -> Vec<u8> {
        self.ident = self.ident.wrapping_add(1);
        let ip_dst = if broadcast || dst == [0, 0, 0, 0] { BROADCAST_IP } else { dst };
        let udp = build_udp(&src, 67, &ip_dst, 68, udp_payload);
        build_ipv4(&src, &ip_dst, 17, &udp, self.ident)
    }

    fn _allocate(&mut self, mac: [u8; 6]) -> Option<[u8; 4]> {
        if let Some(held) = self.mac_ip.get(&mac).copied() {
            return Some(held);
        }
        let now = Self::_now();
        let offered_by_others: Vec<[u8; 4]> =
            self.offered.iter().filter(|(m, _)| **m != mac).map(|(_, ip)| *ip).collect();
        let (first, last) = self.pool;
        let base = [self.twin_ip[0], self.twin_ip[1], self.twin_ip[2]];
        for host in first..=last {
            let ip = [base[0], base[1], base[2], host];
            if self.declined.contains_key(&ip) {
                continue;
            }
            if let Some((lease_mac, expiry)) = self.leases.get(&ip) {
                if *expiry > now && *lease_mac != mac {
                    continue;
                }
            }
            if offered_by_others.contains(&ip) {
                continue;
            }
            return Some(ip);
        }
        None
    }

    fn _in_pool(&self, ip: Option<[u8; 4]>) -> bool {
        let Some(ip) = ip else {
            return false;
        };
        if ip[..3] != self.twin_ip[..3] {
            return false;
        }
        let (first, last) = self.pool;
        first <= ip[3] && ip[3] <= last
    }

    fn _commit(&mut self, mac: [u8; 6], requested: Option<[u8; 4]>) -> Option<[u8; 4]> {
        let offered = self.offered.remove(&mac);
        let now = Self::_now();
        if let Some(offered_ip) = offered {
            if let Some(requested_ip) = requested {
                if requested_ip != offered_ip {
                    return None;
                }
            }
        }
        // The baseline's _commit falls through to a fresh allocation when the
        // REQUEST carries neither a requested address nor a pending offer.
        let candidate = requested.or(offered).or_else(|| self._allocate(mac))?;
        if !self._in_pool(Some(candidate)) {
            return None;
        }
        if let Some((lease_mac, expiry)) = self.leases.get(&candidate) {
            if *expiry > now && *lease_mac != mac {
                return None;
            }
        }
        if self.declined.contains_key(&candidate) {
            return None;
        }
        self.leases.insert(candidate, (mac, now + self.lease_s as u64));
        self.mac_ip.insert(mac, candidate);
        Some(candidate)
    }

    fn _release(&mut self, mac: [u8; 6]) {
        if let Some(ip) = self.mac_ip.remove(&mac) {
            self.leases.remove(&ip);
        }
        self.offered.remove(&mac);
    }

    // ----- DNS ----------------------------------------------------------------

    fn handle_dns(
        &mut self,
        state: &mut ClientState,
        src_ip: [u8; 4],
        src_port: u16,
        payload: &[u8],
    ) -> Option<Reply> {
        let _ = state;
        let parsed = parse_dns_query(payload)?;
        let answer = build_dns_response(payload, parsed.qend, &self.twin_ip)?;
        self.ident = self.ident.wrapping_add(1);
        let udp = build_udp(&self.twin_ip, 53, &src_ip, src_port, &answer);
        Some(Reply::new(0x0800, build_ipv4(&self.twin_ip, &src_ip, 17, &udp, self.ident), false))
    }

    // ----- TCP / HTTP ----------------------------------------------------------

    fn handle_tcp(
        &mut self,
        state: &mut ClientState,
        src_ip: [u8; 4],
        seg: TcpSegment,
    ) -> Option<Reply> {
        let conn_opt = state.tcp.get(&seg.src_port).cloned();
        let mut conn = match conn_opt {
            None => {
                if seg.flags & tcp::FLAG_SYN == 0 || seg.flags & tcp::FLAG_ACK != 0 {
                    return None;
                }
                let mut c = TcpConn::new(src_ip, seg.src_port);
                c.state = TcpConn::SYN_RECEIVED;
                c.rcv_nxt = seg.seq.wrapping_add(1);
                // Send first, then persist: the baseline's TcpConn is a shared
                // object, so the SYN-ACK's advanced snd_nxt and cached segment
                // must land in the map with the connection.
                let reply = self._tcp_send(&mut c, src_ip, tcp::FLAG_SYN | tcp::FLAG_ACK, &[]);
                state.tcp.insert(seg.src_port, c);
                return Some(reply);
            }
            Some(c) if c.state == TcpConn::CLOSED => {
                if seg.flags & tcp::FLAG_SYN == 0 || seg.flags & tcp::FLAG_ACK != 0 {
                    return None;
                }
                let mut c = TcpConn::new(src_ip, seg.src_port);
                c.state = TcpConn::SYN_RECEIVED;
                c.rcv_nxt = seg.seq.wrapping_add(1);
                let reply = self._tcp_send(&mut c, src_ip, tcp::FLAG_SYN | tcp::FLAG_ACK, &[]);
                state.tcp.insert(seg.src_port, c);
                return Some(reply);
            }
            Some(c) => c,
        };

        if conn.state == TcpConn::SYN_RECEIVED {
            if seg.flags & tcp::FLAG_SYN != 0 && seg.flags & tcp::FLAG_ACK == 0 {
                return self._cached_reply(&conn, src_ip);
            }
            if seg.ack == conn.isn.wrapping_add(1) && seg.flags & tcp::FLAG_ACK != 0 {
                conn.state = TcpConn::ESTABLISHED;
            } else if seg.flags & tcp::FLAG_ACK != 0 {
                return None;
            }
        }

        if conn.state != TcpConn::ESTABLISHED {
            return None;
        }

        if seg.flags & tcp::FLAG_RST != 0 {
            conn.state = TcpConn::CLOSED;
            state.tcp.remove(&seg.src_port);
            return None;
        }

        if seg.flags & tcp::FLAG_FIN != 0 {
            // The baseline advances rcv_nxt from the segment's seq.
            conn.rcv_nxt = seg.seq.wrapping_add(seg.payload.len().max(1) as u32);
            conn.state = TcpConn::CLOSED;
            let reply = self._tcp_send(&mut conn, src_ip, tcp::FLAG_FIN | tcp::FLAG_ACK, &[]);
            state.tcp.insert(seg.src_port, conn);
            return Some(reply);
        }

        if seg.payload.is_empty() {
            return None;
        }

        let seq_before = |a: u32, b: u32| a != b && ((a.wrapping_sub(b)) & 0x8000_0000) != 0;
        if seq_before(seg.seq, conn.rcv_nxt) {
            return self._cached_reply(&conn, src_ip);
        }
        if seg.seq != conn.rcv_nxt {
            return None;
        }
        conn.rcv_nxt = conn.rcv_nxt.wrapping_add(seg.payload.len() as u32);
        conn.recv_buf.extend_from_slice(&seg.payload);
        state.tcp.insert(seg.src_port, conn.clone());

        let request = match parse_http_request(&conn.recv_buf) {
            Some(r) if r.complete => r,
            _ => {
                if conn.recv_buf.len() > (1 << 20) {
                    let c = state.tcp.get_mut(&seg.src_port).unwrap();
                    c.state = TcpConn::CLOSED;
                }
                return None;
            }
        };
        {
            let c = state.tcp.get_mut(&seg.src_port).unwrap();
            c.recv_buf.clear();
        }

        let response = self._http(state, src_ip, request);
        let mut conn = state
            .tcp
            .get(&seg.src_port)
            .cloned()
            .unwrap_or_else(|| TcpConn::new(src_ip, seg.src_port));
        let reply = self._tcp_send(
            &mut conn,
            src_ip,
            tcp::FLAG_PSH | tcp::FLAG_ACK | tcp::FLAG_FIN,
            &response,
        );
        state.tcp.insert(seg.src_port, conn);
        Some(reply)
    }

    fn _cached_reply(&mut self, conn: &TcpConn, dst_ip: [u8; 4]) -> Option<Reply> {
        let segment = conn.last_segment.as_ref()?;
        self.ident = self.ident.wrapping_add(1);
        Some(Reply::new(0x0800, build_ipv4(&self.twin_ip, &dst_ip, 6, segment, self.ident), false))
    }

    fn _tcp_send(
        &mut self,
        conn: &mut TcpConn,
        dst_ip: [u8; 4],
        flags: u8,
        payload: &[u8],
    ) -> Reply {
        let segment = build_tcp(
            &self.twin_ip,
            &dst_ip,
            self.http_port,
            conn.client_port,
            conn.snd_nxt,
            conn.rcv_nxt,
            flags,
            payload,
        );
        conn.snd_nxt = conn
            .snd_nxt
            .wrapping_add(payload.len() as u32)
            .wrapping_add(if flags & (tcp::FLAG_SYN | tcp::FLAG_FIN) != 0 { 1 } else { 0 });
        conn.last_segment = Some(segment.clone());
        self.ident = self.ident.wrapping_add(1);
        Reply::new(0x0800, build_ipv4(&self.twin_ip, &dst_ip, 6, &segment, self.ident), false)
    }

    fn _http(&mut self, state: &mut ClientState, src_ip: [u8; 4], request: HttpRequest) -> Vec<u8> {
        let _ = src_ip;
        let host = request
            .headers
            .get(&b"host"[..])
            .map(|v| {
                v.split(|b| *b == b':')
                    .next()
                    .unwrap_or(&v[..])
                    .iter()
                    .filter(|b| **b != b' ')
                    .cloned()
                    .collect::<Vec<u8>>()
            })
            .unwrap_or_default()
            .to_ascii_lowercase();
        let target = request.target.clone();
        let twin_text = ip_to_text(&self.twin_ip);
        let own_host = host.is_empty() || host == twin_text.into_bytes();
        if request.method == b"POST"
            && (own_host || target == b"/" || target == b"/post" || target == b"/password")
        {
            return self._on_psk_post(state, &request);
        }
        if !own_host || is_captive_probe(&host, &target) {
            return build_http_response(
                b"302 Found",
                b"",
                b"text/html",
                &[(b"Location", portal_url(&self.twin_ip).as_bytes())],
            );
        }
        let body = if request.method == b"HEAD" { Vec::new() } else { (self.render_index)() };
        build_http_response(b"200 OK", &body, b"text/html", &[])
    }

    fn _on_psk_post(&mut self, state: &mut ClientState, request: &HttpRequest) -> Vec<u8> {
        // The baseline's `or` chain skips empty fields: a blank psk falls
        // through to `password`, and both blank is a 400.
        let psk = self
            .form_field(&request.body, b"psk")
            .filter(|v| !v.is_empty())
            .or_else(|| self.form_field(&request.body, b"password").filter(|v| !v.is_empty()));
        let Some(psk) = psk else {
            return build_http_response(
                b"400 Bad Request",
                &default_result_page(None),
                b"text/html",
                &[],
            );
        };
        self.psk_submissions += 1;
        let verified = match &self.psk_handler {
            Some(handler) => handler(state.mac, &psk),
            None => None,
        };
        let destination = self.redirect_url.as_bytes();
        let redirect_ok = verified.unwrap_or(false)
            && !destination.is_empty()
            && !destination.contains(&b'\r')
            && !destination.contains(&b'\n');
        if redirect_ok {
            return build_http_response(
                b"302 Found",
                b"",
                b"text/html",
                &[(b"Location", destination)],
            );
        }
        // The verdict page comes from the user's template (the baseline's
        // `self._render_result(verified)`); only the 400 path falls back to the
        // built-in page.
        let result = (self.render_result)(verified);
        if verified == Some(false) {
            return build_http_response(
                b"200 OK",
                &result,
                b"text/html",
                &[(b"Refresh", b"2; url=/")],
            );
        }
        build_http_response(b"200 OK", &result, b"text/html", &[])
    }

    fn form_field(&self, body: &[u8], name: &[u8]) -> Option<String> {
        let text = String::from_utf8_lossy(body).into_owned();
        let values: BTreeMap<String, Vec<String>> = form_parse_qs(&text);
        values.get(&String::from_utf8_lossy(name).into_owned()).and_then(|v| v.first().cloned())
    }
}

fn portal_url(twin_ip: &[u8; 4]) -> String {
    format!("http://{}.{}.{}.{}/", twin_ip[0], twin_ip[1], twin_ip[2], twin_ip[3])
}

fn ip_to_text(ip: &[u8; 4]) -> String {
    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
}

/// Simple URL-encoded form parser: `key=value&key2=value2`.
fn form_parse_qs(text: &str) -> BTreeMap<String, Vec<String>> {
    let mut out: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for pair in text.split('&') {
        let mut kv = pair.splitn(2, '=');
        let key = kv.next().unwrap_or("");
        let value = kv.next().unwrap_or("");
        let key = url_decode(key);
        let value = url_decode(value);
        out.entry(key).or_default().push(value);
    }
    out
}

fn url_decode(s: &str) -> String {
    let mut out = String::new();
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        // The baseline's parse_qs maps '+' to a space as well as %XX.
        if bytes[i] == b'+' {
            out.push(' ');
            i += 1;
            continue;
        }
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = hex_digit(bytes[i + 1]);
            let lo = hex_digit(bytes[i + 2]);
            if let Some(h) = hi {
                if let Some(l) = lo {
                    out.push(((h << 4) | l) as char);
                    i += 3;
                    continue;
                }
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

fn hex_digit(c: u8) -> Option<u8> {
    match c {
        b'0'..=b'9' => Some(c - b'0'),
        b'a'..=b'f' => Some(c - b'a' + 10),
        b'A'..=b'F' => Some(c - b'A' + 10),
        _ => None,
    }
}

fn default_result_page(verified: Option<bool>) -> Vec<u8> {
    let (title, line) = match verified {
        Some(true) => {
            ("Password accepted", "The password was verified against the captured handshake.")
        }
        Some(false) => {
            ("Incorrect password", "That password does not match. <a href=\"/\">Try again</a>.")
        }
        None => ("Password received", "Thank you. You can close this page."),
    };
    format!(
        "<html><head><meta name='viewport' content='width=device-width'><title>{}</title></head><body><h1>{}</h1><p>{}</p></body></html>",
        title, title, line
    )
    .into_bytes()
}
