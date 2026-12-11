use std::ffi::c_void;
use std::mem::{align_of, size_of, zeroed};
use std::net::Ipv4Addr;
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use windows::core::PSTR;
use windows::Win32::Networking::WinSock::{
    bind, closesocket, setsockopt, socket, WSACleanup, WSAGetLastError, WSAIoctl, WSASendMsg,
    WSAStartup, AF_INET, CMSGHDR, IN_ADDR, IN_ADDR_0, IN_PKTINFO, IPPROTO_IP, IPPROTO_UDP,
    IP_PKTINFO, LPFN_WSARECVMSG, SIO_GET_EXTENSION_FUNCTION_POINTER, SOCKADDR, SOCKADDR_IN,
    SOCKET, SOCKET_ERROR, SOCK_DGRAM, SOL_SOCKET, SO_BROADCAST, SO_RCVTIMEO, SO_REUSEADDR,
    WSABUF, WSADATA, WSAETIMEDOUT, WSAID_WSARECVMSG, WSAMSG,
};

use crate::leases::{SharedLeaseTable, SharedMacPolicy, DEFAULT_LEASE_SECS};
use crate::packet::{build_reply, DhcpReplyParams, DhcpRequest, MessageType, FLAG_BROADCAST};
use crate::{DhcpDnsError, Result};

#[derive(Debug, Clone)]
pub struct DhcpConfig {
    pub ap_if_index: u32,
    pub gateway: Ipv4Addr,
    /// عناوين DNS التي تُسلّم للعملاء (غالباً عنوان البوابة نفسه لتوجيههم إلى vap-dns)
    pub advertised_dns: Vec<Ipv4Addr>,
}

pub struct DhcpServerHandle {
    stop_flag: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl DhcpServerHandle {
    pub fn start(
        cfg: DhcpConfig,
        leases: SharedLeaseTable,
        policy: SharedMacPolicy,
    ) -> Result<Self> {
        let stop_flag = Arc::new(AtomicBool::new(false));
        let stop_clone = Arc::clone(&stop_flag);

        // تهيئة المقبس على الخيط الحالي أولاً لإرجاع أي خطأ (مثل انشغال المنفذ 67) فوراً
        let raw_sock = open_dhcp_socket()?;
        let wsa_recv_msg = load_wsarecvmsg(raw_sock)?;

        let join = thread::Builder::new()
            .name("vap-dhcp".into())
            .spawn(move || {
                run_dhcp_loop(raw_sock, wsa_recv_msg, cfg, leases, policy, stop_clone);
                unsafe {
                    closesocket(raw_sock);
                    WSACleanup();
                }
            })?;

        Ok(Self {
            stop_flag,
            join: Some(join),
        })
    }

    pub fn stop(&mut self) {
        self.stop_flag.store(true, Ordering::SeqCst);
        if let Some(h) = self.join.take() {
            let _ = h.join();
        }
    }
}

impl Drop for DhcpServerHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn open_dhcp_socket() -> Result<SOCKET> {
    unsafe {
        let mut wsa_data: WSADATA = zeroed();
        let err = WSAStartup(0x0202, &mut wsa_data);
        if err != 0 {
            return Err(DhcpDnsError::Winsock(err));
        }

        let sock = socket(AF_INET.0 as i32, SOCK_DGRAM, IPPROTO_UDP.0)
            .map_err(|_| DhcpDnsError::Winsock(WSAGetLastError().0))?;

        let one: i32 = 1;
        let one_bytes = one.to_ne_bytes();

        for (level, opt) in [
            (SOL_SOCKET, SO_REUSEADDR),
            (SOL_SOCKET, SO_BROADCAST),
            (IPPROTO_IP.0, IP_PKTINFO),
        ] {
            if setsockopt(sock, level, opt, Some(&one_bytes)) == SOCKET_ERROR {
                let code = WSAGetLastError().0;
                closesocket(sock);
                WSACleanup();
                return Err(DhcpDnsError::Winsock(code));
            }
        }

        // مهلة استقبال 250ms لفحص إشارة التوقف بسلاسة
        let timeout_ms: u32 = 250;
        let _ = setsockopt(
            sock,
            SOL_SOCKET,
            SO_RCVTIMEO,
            Some(&timeout_ms.to_ne_bytes()),
        );

        let mut addr: SOCKADDR_IN = zeroed();
        addr.sin_family = AF_INET;
        addr.sin_port = 67u16.to_be();
        addr.sin_addr = IN_ADDR {
            S_un: IN_ADDR_0 { S_addr: 0 }, // 0.0.0.0:67 لاستقبال البث 255.255.255.255
        };

        if bind(
            sock,
            &addr as *const SOCKADDR_IN as *const SOCKADDR,
            size_of::<SOCKADDR_IN>() as i32,
        ) == SOCKET_ERROR
        {
            let code = WSAGetLastError().0;
            closesocket(sock);
            WSACleanup();
            return Err(DhcpDnsError::Winsock(code));
        }

        Ok(sock)
    }
}

fn load_wsarecvmsg(sock: SOCKET) -> Result<LPFN_WSARECVMSG> {
    unsafe {
        let mut guid = WSAID_WSARECVMSG;
        let mut func: LPFN_WSARECVMSG = None;
        let mut bytes_returned: u32 = 0;

        let ret = WSAIoctl(
            sock,
            SIO_GET_EXTENSION_FUNCTION_POINTER,
            Some(&mut guid as *mut _ as *const c_void),
            size_of::<windows::core::GUID>() as u32,
            Some(&mut func as *mut _ as *mut c_void),
            size_of::<LPFN_WSARECVMSG>() as u32,
            &mut bytes_returned,
            None,
            None,
        );

        if ret == SOCKET_ERROR || func.is_none() {
            let code = WSAGetLastError().0;
            closesocket(sock);
            WSACleanup();
            return Err(DhcpDnsError::Winsock(code));
        }
        Ok(func)
    }
}

fn run_dhcp_loop(
    sock: SOCKET,
    wsa_recv_msg: LPFN_WSARECVMSG,
    cfg: DhcpConfig,
    leases: SharedLeaseTable,
    policy: SharedMacPolicy,
    stop_flag: Arc<AtomicBool>,
) {
    let recv_fn = match wsa_recv_msg {
        Some(f) => f,
        None => return,
    };

    let mut data_buf = [0u8; 1500];
    let mut ctrl_buf = [0u8; 256];

    while !stop_flag.load(Ordering::Relaxed) {
        let mut src_addr: SOCKADDR_IN = unsafe { zeroed() };
        let mut wsabuf = WSABUF {
            len: data_buf.len() as u32,
            buf: PSTR(data_buf.as_mut_ptr()),
        };
        let mut msg = WSAMSG {
            name: &mut src_addr as *mut SOCKADDR_IN as *mut SOCKADDR,
            namelen: size_of::<SOCKADDR_IN>() as i32,
            lpBuffers: &mut wsabuf,
            dwBufferCount: 1,
            Control: WSABUF {
                len: ctrl_buf.len() as u32,
                buf: PSTR(ctrl_buf.as_mut_ptr()),
            },
            dwFlags: 0,
        };

        let mut received: u32 = 0;
        let rc = unsafe { recv_fn(sock, &mut msg, &mut received, ptr::null_mut(), None) };
        if rc == SOCKET_ERROR {
            let err = unsafe { WSAGetLastError() };
            if err == WSAETIMEDOUT {
                continue;
            }
            continue;
        }

        // التحقق الصارم عبر IP_PKTINFO: تجاهل أي حزمة ليست من محول نقطة الاتصال
        let Some(rx_if_index) = extract_pktinfo_ifindex(&ctrl_buf[..msg.Control.len as usize])
        else {
            continue;
        };
        if rx_if_index != cfg.ap_if_index {
            continue;
        }

        let Some(req) = DhcpRequest::parse(&data_buf[..received as usize]) else {
            continue;
        };

        // إذا كان الطلب موجّهاً لخادم DHCP آخر نتجاهله
        if let Some(sid) = req.server_id {
            if sid != cfg.gateway {
                continue;
            }
        }

        // التحقق الحي من قوائم الحظر والسماح (blocklist / allowlist / allow_only)
        let permitted = policy
            .read()
            .map(|p| p.is_permitted(req.chaddr))
            .unwrap_or(true);

        if !permitted {
            if req.msg_type == MessageType::Request {
                let nak = build_reply(&DhcpReplyParams {
                    msg_type: MessageType::Nak,
                    xid: req.xid,
                    flags: FLAG_BROADCAST,
                    yiaddr: Ipv4Addr::UNSPECIFIED,
                    gateway: cfg.gateway,
                    chaddr: req.chaddr,
                    lease_secs: 0,
                    dns_servers: &[],
                });
                let _ = send_dhcp_via_if(sock, cfg.ap_if_index, cfg.gateway, Ipv4Addr::BROADCAST, &nak);
            }
            continue;
        }

        match req.msg_type {
            MessageType::Discover => {
                let offered = leases
                    .write()
                    .ok()
                    .and_then(|mut t| t.allocate(req.chaddr, req.requested_ip, req.hostname.clone(), false));

                if let Some(yiaddr) = offered {
                    let pkt = build_reply(&DhcpReplyParams {
                        msg_type: MessageType::Offer,
                        xid: req.xid,
                        flags: req.flags,
                        yiaddr,
                        gateway: cfg.gateway,
                        chaddr: req.chaddr,
                        lease_secs: DEFAULT_LEASE_SECS,
                        dns_servers: &cfg.advertised_dns,
                    });
                    let dst = if req.wants_broadcast() {
                        Ipv4Addr::BROADCAST
                    } else {
                        yiaddr
                    };
                    let _ = send_dhcp_via_if(sock, cfg.ap_if_index, cfg.gateway, dst, &pkt);
                }
            }

            MessageType::Request => {
                let target_ip = req.requested_ip.or_else(|| {
                    if !req.ciaddr.is_unspecified() {
                        Some(req.ciaddr)
                    } else {
                        None
                    }
                });

                let assigned = leases
                    .write()
                    .ok()
                    .and_then(|mut t| t.allocate(req.chaddr, target_ip, req.hostname.clone(), true));

                match assigned {
                    Some(yiaddr) => {
                        // إذا طلب العميل IP خارج نطاق البوابة نرد بـ NAK لإجباره على تجديد الإيجار
                        if let Some(req_ip) = target_ip {
                            if req_ip != yiaddr {
                                let nak = build_reply(&DhcpReplyParams {
                                    msg_type: MessageType::Nak,
                                    xid: req.xid,
                                    flags: FLAG_BROADCAST,
                                    yiaddr: Ipv4Addr::UNSPECIFIED,
                                    gateway: cfg.gateway,
                                    chaddr: req.chaddr,
                                    lease_secs: 0,
                                    dns_servers: &[],
                                });
                                let _ = send_dhcp_via_if(
                                    sock,
                                    cfg.ap_if_index,
                                    cfg.gateway,
                                    Ipv4Addr::BROADCAST,
                                    &nak,
                                );
                                continue;
                            }
                        }

                        let pkt = build_reply(&DhcpReplyParams {
                            msg_type: MessageType::Ack,
                            xid: req.xid,
                            flags: req.flags,
                            yiaddr,
                            gateway: cfg.gateway,
                            chaddr: req.chaddr,
                            lease_secs: DEFAULT_LEASE_SECS,
                            dns_servers: &cfg.advertised_dns,
                        });
                        let dst = if req.wants_broadcast() {
                            Ipv4Addr::BROADCAST
                        } else {
                            yiaddr
                        };
                        let _ = send_dhcp_via_if(sock, cfg.ap_if_index, cfg.gateway, dst, &pkt);
                    }
                    None => {
                        let nak = build_reply(&DhcpReplyParams {
                            msg_type: MessageType::Nak,
                            xid: req.xid,
                            flags: FLAG_BROADCAST,
                            yiaddr: Ipv4Addr::UNSPECIFIED,
                            gateway: cfg.gateway,
                            chaddr: req.chaddr,
                            lease_secs: 0,
                            dns_servers: &[],
                        });
                        let _ = send_dhcp_via_if(
                            sock,
                            cfg.ap_if_index,
                            cfg.gateway,
                            Ipv4Addr::BROADCAST,
                            &nak,
                        );
                    }
                }
            }

            MessageType::Release => {
                if let Ok(mut t) = leases.write() {
                    t.release(req.chaddr);
                }
            }

            MessageType::Inform => {
                let pkt = build_reply(&DhcpReplyParams {
                    msg_type: MessageType::Ack,
                    xid: req.xid,
                    flags: req.flags,
                    yiaddr: Ipv4Addr::UNSPECIFIED,
                    gateway: cfg.gateway,
                    chaddr: req.chaddr,
                    lease_secs: 0,
                    dns_servers: &cfg.advertised_dns,
                });
                let dst = if !req.ciaddr.is_unspecified() {
                    req.ciaddr
                } else {
                    Ipv4Addr::BROADCAST
                };
                let _ = send_dhcp_via_if(sock, cfg.ap_if_index, cfg.gateway, dst, &pkt);
            }

            _ => {}
        }
    }
}

/// إرسال رد DHCP عبر WSASendMsg مع تحديد ipi_ifindex و ipi_addr في IP_PKTINFO
fn send_dhcp_via_if(
    sock: SOCKET,
    ap_if_index: u32,
    gateway: Ipv4Addr,
    dst_ip: Ipv4Addr,
    payload: &[u8],
) -> std::result::Result<(), i32> {
    unsafe {
        let mut dst: SOCKADDR_IN = zeroed();
        dst.sin_family = AF_INET;
        dst.sin_port = 68u16.to_be();
        dst.sin_addr = IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(dst_ip.octets()),
            },
        };

        let hdr_aligned = align_up(size_of::<CMSGHDR>(), align_of::<usize>());
        let total_len = hdr_aligned + size_of::<IN_PKTINFO>();
        let mut ctrl = vec![0u8; align_up(total_len, align_of::<usize>())];

        let cmsg = ctrl.as_mut_ptr() as *mut CMSGHDR;
        (*cmsg).cmsg_len = total_len;
        (*cmsg).cmsg_level = IPPROTO_IP.0;
        (*cmsg).cmsg_type = IP_PKTINFO;

        let pktinfo = ctrl.as_mut_ptr().add(hdr_aligned) as *mut IN_PKTINFO;
        (*pktinfo).ipi_addr = IN_ADDR {
            S_un: IN_ADDR_0 {
                S_addr: u32::from_ne_bytes(gateway.octets()),
            },
        };
        (*pktinfo).ipi_ifindex = ap_if_index;

        let mut wsabuf = WSABUF {
            len: payload.len() as u32,
            buf: PSTR(payload.as_ptr() as *mut u8),
        };
        let msg = WSAMSG {
            name: &mut dst as *mut SOCKADDR_IN as *mut SOCKADDR,
            namelen: size_of::<SOCKADDR_IN>() as i32,
            lpBuffers: &mut wsabuf,
            dwBufferCount: 1,
            Control: WSABUF {
                len: ctrl.len() as u32,
                buf: PSTR(ctrl.as_mut_ptr()),
            },
            dwFlags: 0,
        };

        let mut sent: u32 = 0;
        let rc = WSASendMsg(sock, &msg, 0, Some(&mut sent), None, None);
        if rc == SOCKET_ERROR {
            Err(WSAGetLastError().0)
        } else {
            Ok(())
        }
    }
}

fn extract_pktinfo_ifindex(ctrl: &[u8]) -> Option<u32> {
    let hdr_aligned = align_up(size_of::<CMSGHDR>(), align_of::<usize>());
    let mut offset = 0;

    while offset + size_of::<CMSGHDR>() <= ctrl.len() {
        let hdr = unsafe { &*(ctrl.as_ptr().add(offset) as *const CMSGHDR) };
        if hdr.cmsg_len < size_of::<CMSGHDR>() || offset + hdr.cmsg_len > ctrl.len() {
            break;
        }
        if hdr.cmsg_level == IPPROTO_IP.0
            && hdr.cmsg_type == IP_PKTINFO
            && hdr.cmsg_len >= hdr_aligned + size_of::<IN_PKTINFO>()
        {
            let info = unsafe { &*(ctrl.as_ptr().add(offset + hdr_aligned) as *const IN_PKTINFO) };
            return Some(info.ipi_ifindex);
        }
        offset += align_up(hdr.cmsg_len, align_of::<usize>());
    }
    None
}

#[inline]
fn align_up(val: usize, align: usize) -> usize {
    (val + align - 1) & !(align - 1)
}
