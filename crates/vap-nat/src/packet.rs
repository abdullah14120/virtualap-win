use std::net::Ipv4Addr;

pub const PROTO_ICMP: u8 = 1;
pub const PROTO_TCP: u8 = 6;
pub const PROTO_UDP: u8 = 17;

pub const TCP_FLAG_FIN: u8 = 0x01;
pub const TCP_FLAG_SYN: u8 = 0x02;
pub const TCP_FLAG_RST: u8 = 0x04;

const ICMP_ECHO_REPLY: u8 = 0;
const ICMP_DESTINATION_UNREACHABLE: u8 = 3;
const ICMP_ECHO_REQUEST: u8 = 8;
const ICMP_TIME_EXCEEDED: u8 = 11;

/// أكبر عدد من كلمات IPv4 المسموح بها في الترويسة:
/// 4 بتات × 15 = 60 بايت.
const IPV4_MIN_HEADER_LEN: usize = 20;
const IPV4_MAX_HEADER_LEN: usize = 60;
const ICMP_ERROR_HEADER_LEN: usize = 8;
const EMBEDDED_L4_MIN_LEN: usize = 8;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NatProto {
    Tcp,
    Udp,
    Icmp,
}

impl NatProto {
    #[inline]
    pub const fn protocol_number(self) -> u8 {
        match self {
            Self::Icmp => PROTO_ICMP,
            Self::Tcp => PROTO_TCP,
            Self::Udp => PROTO_UDP,
        }
    }
}

#[derive(Debug, Clone, Copy)]
pub struct ParsedIpv4 {
    pub ihl: usize,
    pub protocol: u8,
    pub src_ip: Ipv4Addr,
    pub dst_ip: Ipv4Addr,
}

#[derive(Debug, Clone, Copy)]
pub enum L4Info {
    Tcp {
        src_port: u16,
        dst_port: u16,
        flags: u8,
    },
    Udp {
        src_port: u16,
        dst_port: u16,
    },
    IcmpEcho {
        /// 8 = Echo Request، و0 = Echo Reply.
        icmp_type: u8,
        echo_id: u16,
    },
    /// خطأ ICMP يحتوي ترويسة الحزمة الأصلية وأول 8 بايت من طبقة النقل.
    IcmpErrorEmbedded {
        inner_offset: usize,
        inner_ihl: usize,
        inner_proto: NatProto,
        inner_src_port: u16,
        inner_dst_ip: Ipv4Addr,
        inner_dst_port: u16,
    },
}

/// يحلل حزمة IPv4 كاملة.
///
/// على عكس ترويسة IPv4 المضمنة في ICMP Error، يجب أن تكون الحزمة كاملة
/// وأن يكون Total Length متوافقًا مع Buffer الفعلي.
pub fn parse_ipv4(buf: &[u8]) -> Option<ParsedIpv4> {
    let parsed = parse_ipv4_header(buf)?;
    let total_len = read_be_u16(buf, 2)? as usize;

    if total_len < parsed.ihl || total_len > buf.len() {
        return None;
    }

    Some(parsed)
}

/// يحلل TCP/UDP/ICMP دون تجاوز حدود الحزمة.
///
/// لا يدعم NAT الحالي إعادة تجميع IPv4 Fragments؛ لذلك تُرفض الحزم المجزأة
/// هنا بدل تعديل أول Fragment وترك بقية الأجزاء بعناوين غير مترجمة.
pub fn parse_l4(buf: &[u8], ip: &ParsedIpv4) -> Option<L4Info> {
    let ihl = ip.ihl;

    if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&ihl) {
        return None;
    }

    let total_len = read_be_u16(buf, 2)? as usize;
    if total_len < ihl || total_len > buf.len() {
        return None;
    }

    // MF + Fragment Offset. علامة DF وحدها لا تمنع التحليل.
    let fragment_field = read_be_u16(buf, 6)?;
    if fragment_field & 0x3FFF != 0 {
        return None;
    }

    match ip.protocol {
        PROTO_TCP => {
            let tcp_end = ihl.checked_add(IPV4_MIN_HEADER_LEN)?;
            if tcp_end > total_len {
                return None;
            }

            let data_offset = ((buf[ihl + 12] >> 4) as usize) * 4;
            if data_offset < IPV4_MIN_HEADER_LEN {
                return None;
            }

            let tcp_header_end = ihl.checked_add(data_offset)?;
            if tcp_header_end > total_len {
                return None;
            }

            Some(L4Info::Tcp {
                src_port: read_be_u16(buf, ihl)?,
                dst_port: read_be_u16(buf, ihl + 2)?,
                flags: buf[ihl + 13],
            })
        }

        PROTO_UDP => {
            let udp_end = ihl.checked_add(EMBEDDED_L4_MIN_LEN)?;
            if udp_end > total_len {
                return None;
            }

            let udp_len = read_be_u16(buf, ihl + 4)? as usize;
            if udp_len < EMBEDDED_L4_MIN_LEN {
                return None;
            }

            let declared_end = ihl.checked_add(udp_len)?;
            if declared_end > total_len {
                return None;
            }

            Some(L4Info::Udp {
                src_port: read_be_u16(buf, ihl)?,
                dst_port: read_be_u16(buf, ihl + 2)?,
            })
        }

        PROTO_ICMP => {
            let icmp_end = ihl.checked_add(ICMP_ERROR_HEADER_LEN)?;
            if icmp_end > total_len {
                return None;
            }

            let icmp_type = buf[ihl];

            match icmp_type {
                ICMP_ECHO_REQUEST | ICMP_ECHO_REPLY => Some(L4Info::IcmpEcho {
                    icmp_type,
                    echo_id: read_be_u16(buf, ihl + 4)?,
                }),

                ICMP_DESTINATION_UNREACHABLE | ICMP_TIME_EXCEEDED => {
                    parse_embedded_icmp_error(buf, ihl, total_len)
                }

                _ => None,
            }
        }

        _ => None,
    }
}

/// يحلل الحزمة المقتبسة داخل ICMP Error.
///
/// لا نتحقق هنا من أن Total Length الأصلي موجود بالكامل داخل Buffer؛
/// المعيار يقتضي اقتباس الترويسة وأول 8 بايت فقط من الحمولة الأصلية.
fn parse_embedded_icmp_error(
    buf: &[u8],
    outer_ihl: usize,
    outer_total_len: usize,
) -> Option<L4Info> {
    let inner_offset = outer_ihl.checked_add(ICMP_ERROR_HEADER_LEN)?;

    if inner_offset.checked_add(IPV4_MIN_HEADER_LEN)? > outer_total_len {
        return None;
    }

    let inner_ip = parse_ipv4_header(&buf[inner_offset..outer_total_len])?;
    let l4_offset = inner_offset.checked_add(inner_ip.ihl)?;

    // لا نستدعي parse_l4 للحزمة الداخلية؛ لأنها مقتبسة ومبتورة عمدًا.
    if l4_offset.checked_add(EMBEDDED_L4_MIN_LEN)? > outer_total_len {
        return None;
    }

    let (inner_proto, inner_src_port, inner_dst_port) = match inner_ip.protocol {
        PROTO_TCP => (
            NatProto::Tcp,
            read_be_u16(buf, l4_offset)?,
            read_be_u16(buf, l4_offset + 2)?,
        ),

        PROTO_UDP => (
            NatProto::Udp,
            read_be_u16(buf, l4_offset)?,
            read_be_u16(buf, l4_offset + 2)?,
        ),

        PROTO_ICMP => {
            let inner_type = buf[l4_offset];

            // لا نعيد معرفًا من Timestamp أو أخطاء ICMP متداخلة.
            if !matches!(inner_type, ICMP_ECHO_REQUEST | ICMP_ECHO_REPLY) {
                return None;
            }

            (
                NatProto::Icmp,
                read_be_u16(buf, l4_offset + 4)?,
                0,
            )
        }

        _ => return None,
    };

    Some(L4Info::IcmpErrorEmbedded {
        inner_offset,
        inner_ihl: inner_ip.ihl,
        inner_proto,
        inner_src_port,
        inner_dst_ip: inner_ip.dst_ip,
        inner_dst_port,
    })
}

/// يحلل ترويسة IPv4 فقط دون اشتراط وجود كامل الحمولة.
fn parse_ipv4_header(buf: &[u8]) -> Option<ParsedIpv4> {
    if buf.len() < IPV4_MIN_HEADER_LEN || buf[0] >> 4 != 4 {
        return None;
    }

    let ihl = ((buf[0] & 0x0F) as usize) * 4;
    if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&ihl) || ihl > buf.len() {
        return None;
    }

    Some(ParsedIpv4 {
        ihl,
        protocol: buf[9],
        src_ip: Ipv4Addr::new(buf[12], buf[13], buf[14], buf[15]),
        dst_ip: Ipv4Addr::new(buf[16], buf[17], buf[18], buf[19]),
    })
}

#[inline]
pub fn set_src_ip(buf: &mut [u8], ip: Ipv4Addr) {
    debug_assert!(buf.len() >= 16);
    buf[12..16].copy_from_slice(&ip.octets());
}

#[inline]
pub fn set_dst_ip(buf: &mut [u8], ip: Ipv4Addr) {
    debug_assert!(buf.len() >= 20);
    buf[16..20].copy_from_slice(&ip.octets());
}

#[inline]
pub fn set_ttl(buf: &mut [u8], ttl: u8) {
    debug_assert!(buf.len() >= 9);
    buf[8] = ttl;
}

#[inline]
pub fn set_src_port(buf: &mut [u8], ihl: usize, port: u16) {
    debug_assert!(range_is_valid(buf.len(), ihl, 2));
    buf[ihl..ihl + 2].copy_from_slice(&port.to_be_bytes());
}

#[inline]
pub fn set_dst_port(buf: &mut [u8], ihl: usize, port: u16) {
    debug_assert!(range_is_valid(buf.len(), ihl + 2, 2));
    buf[ihl + 2..ihl + 4].copy_from_slice(&port.to_be_bytes());
}

#[inline]
pub fn set_icmp_echo_id(buf: &mut [u8], ihl: usize, id: u16) {
    debug_assert!(range_is_valid(buf.len(), ihl + 4, 2));
    buf[ihl + 4..ihl + 6].copy_from_slice(&id.to_be_bytes());
}

/// يعيد كتابة الحزمة المضمنة في ICMP Error وارد إلى عميل:
///
/// ```text
/// Upstream:mapped_port -> Client:client_port
/// ```
///
/// أي تحويل مصدر الحزمة المضمنة من عنوان Upstream إلى عنوان العميل.
///
/// تعيد true عند نجاح التعديل، وfalse إذا كانت الحزمة المضمنة مبتورة
/// أو غير صالحة. يجب على المستدعي إعادة حساب Checksum الخاص بـ ICMP
/// الخارجي وترويسة IPv4 الخارجية قبل الإرسال.
pub fn rewrite_icmp_error_inner(
    buf: &mut [u8],
    inner_offset: usize,
    inner_ihl: usize,
    inner_proto: NatProto,
    client_ip: Ipv4Addr,
    client_port: u16,
) -> bool {
    rewrite_embedded_address_and_port(
        buf,
        inner_offset,
        inner_ihl,
        inner_proto,
        client_ip,
        client_port,
        EmbeddedField::Source,
    )
}

/// يعيد كتابة الحزمة المضمنة في ICMP Error صادر من عميل:
///
/// ```text
/// Remote:remote_port -> Client:client_port
/// ```
///
/// لتصبح بالشكل الذي كان ظاهرًا على Upstream:
///
/// ```text
/// Remote:remote_port -> Upstream:mapped_port
/// ```
///
/// هذه الدالة لا تعدل ترويسة IPv4 الخارجية؛ هذه مسؤولية محرك NAT.
pub fn rewrite_icmp_error_inner_to_upstream(
    buf: &mut [u8],
    inner_offset: usize,
    inner_ihl: usize,
    inner_proto: NatProto,
    upstream_ip: Ipv4Addr,
    mapped_port: u16,
) -> bool {
    rewrite_embedded_address_and_port(
        buf,
        inner_offset,
        inner_ihl,
        inner_proto,
        upstream_ip,
        mapped_port,
        EmbeddedField::Destination,
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EmbeddedField {
    Source,
    Destination,
}

fn rewrite_embedded_address_and_port(
    buf: &mut [u8],
    inner_offset: usize,
    inner_ihl: usize,
    inner_proto: NatProto,
    new_ip: Ipv4Addr,
    new_port: u16,
    field: EmbeddedField,
) -> bool {
    if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&inner_ihl) {
        return false;
    }

    let Some(inner_end) = inner_offset.checked_add(inner_ihl) else {
        return false;
    };

    if inner_end > buf.len() {
        return false;
    }

    let l4_offset = inner_end;

    // جميع الصيغ المدعومة تحتاج أول 8 بايت على الأقل.
    if !range_is_valid(buf.len(), l4_offset, EMBEDDED_L4_MIN_LEN) {
        return false;
    }

    let ip_field_offset = match field {
        EmbeddedField::Source => inner_offset + 12,
        EmbeddedField::Destination => inner_offset + 16,
    };

    let port_field_offset = match (inner_proto, field) {
        (NatProto::Tcp | NatProto::Udp, EmbeddedField::Source) => l4_offset,
        (NatProto::Tcp | NatProto::Udp, EmbeddedField::Destination) => l4_offset + 2,

        // بالنسبة إلى ICMP Echo، المنفذ هو Echo Identifier في الحالتين.
        (NatProto::Icmp, _) => l4_offset + 4,
    };

    let Some(old_ip_bytes) = buf.get(ip_field_offset..ip_field_offset + 4) else {
        return false;
    };

    let old_ip = Ipv4Addr::new(
        old_ip_bytes[0],
        old_ip_bytes[1],
        old_ip_bytes[2],
        old_ip_bytes[3],
    );

    let Some(old_port) = read_be_u16(buf, port_field_offset) else {
        return false;
    };

    // يجب تحديث L4 checksum قبل استبدال القيم التي بُني عليها التحديث.
    update_embedded_transport_checksum(
        buf,
        l4_offset,
        inner_proto,
        old_ip,
        new_ip,
        old_port,
        new_port,
    );

    write_be_u16(buf, port_field_offset, new_port);
    buf[ip_field_offset..ip_field_offset + 4].copy_from_slice(&new_ip.octets());

    // IPv4 checksum لا يحتوي المنافذ، لكنه يتغير دائمًا مع تغير العنوان.
    buf[inner_offset + 10..inner_offset + 12].fill(0);
    let header_checksum = internet_checksum(&buf[inner_offset..inner_end]);
    write_be_u16(buf, inner_offset + 10, header_checksum);

    true
}

/// يحدّث Checksum المضمن تدريجيًا وفق RFC 1624.
///
/// لا يمكن حساب TCP/UDP checksum من الصفر هنا، لأن ICMP Error لا يحتوي
/// الحمولة الأصلية كاملة. إذا كان حقل checksum نفسه غير موجود داخل
/// الاقتباس، نتركه دون تعديل، كما يحدث غالبًا مع TCP المقتبس إلى 8 بايت.
fn update_embedded_transport_checksum(
    buf: &mut [u8],
    l4_offset: usize,
    proto: NatProto,
    old_ip: Ipv4Addr,
    new_ip: Ipv4Addr,
    old_port: u16,
    new_port: u16,
) {
    match proto {
        NatProto::Tcp => {
            // Source/Dest ports عند +0/+2، وTCP checksum عند +16.
            let checksum_offset = l4_offset + 16;

            if let Some(old_checksum) = read_be_u16(buf, checksum_offset) {
                // TCP checksum إلزامي؛ الصفر هنا ليس قيمة صالحة نعتمد عليها.
                if old_checksum != 0 {
                    let changes = address_and_port_changes(
                        old_ip, new_ip, old_port, new_port,
                    );

                    let new_checksum =
                        update_internet_checksum(old_checksum, &changes);

                    write_be_u16(buf, checksum_offset, new_checksum);
                }
            }
        }

        NatProto::Udp => {
            let checksum_offset = l4_offset + 6;

            if let Some(old_checksum) = read_be_u16(buf, checksum_offset) {
                // القيمة صفر تعني أن UDP checksum غير مستخدم في IPv4.
                if old_checksum != 0 {
                    let changes = address_and_port_changes(
                        old_ip, new_ip, old_port, new_port,
                    );

                    let mut new_checksum =
                        update_internet_checksum(old_checksum, &changes);

                    // RFC 768: النتيجة الحسابية صفر تُرسل كـ 0xFFFF.
                    if new_checksum == 0 {
                        new_checksum = 0xFFFF;
                    }

                    write_be_u16(buf, checksum_offset, new_checksum);
                }
            }
        }

        NatProto::Icmp => {
            // ICMP checksum لا يستخدم IPv4 pseudo-header؛ يتغير فقط مع
            // تعديل Echo Identifier.
            let checksum_offset = l4_offset + 2;

            if let Some(old_checksum) = read_be_u16(buf, checksum_offset) {
                let new_checksum = update_internet_checksum(
                    old_checksum,
                    &[(old_port, new_port)],
                );

                write_be_u16(buf, checksum_offset, new_checksum);
            }
        }
    }
}

fn address_and_port_changes(
    old_ip: Ipv4Addr,
    new_ip: Ipv4Addr,
    old_port: u16,
    new_port: u16,
) -> [(u16, u16); 3] {
    let old = old_ip.octets();
    let new = new_ip.octets();

    [
        (
            u16::from_be_bytes([old[0], old[1]]),
            u16::from_be_bytes([new[0], new[1]]),
        ),
        (
            u16::from_be_bytes([old[2], old[3]]),
            u16::from_be_bytes([new[2], new[3]]),
        ),
        (old_port, new_port),
    ]
}

/// يحسب Internet Checksum العام بطريقة صحيحة حتى مع طول فردي.
///
/// يمكن استخدامه لترويسة IPv4 أو ICMP أو أي Buffer مستوفٍ لشروط
/// Internet Checksum. عند حساب Checksum ترويسة يجب تصفير حقلها أولًا.
pub fn internet_checksum(bytes: &[u8]) -> u16 {
    let mut sum = 0u32;
    let mut chunks = bytes.chunks_exact(2);

    for chunk in &mut chunks {
        sum += u16::from_be_bytes([chunk[0], chunk[1]]) as u32;
    }

    if let Some(last_byte) = chunks.remainder().first() {
        sum += (*last_byte as u32) << 8;
    }

    !fold_checksum(sum)
}

/// تحديث تدريجي وفق RFC 1624:
///
/// ```text
/// HC' = ~(~HC + ~old_value + new_value)
/// ```
///
/// كل عنصر في التغييرات هو `(الكلمة القديمة, الكلمة الجديدة)`.
pub fn update_internet_checksum(
    previous_checksum: u16,
    changes: &[(u16, u16)],
) -> u16 {
    let mut sum = (!previous_checksum) as u64;

    for &(old_value, new_value) in changes {
        sum += (!old_value) as u64;
        sum += new_value as u64;
    }

    !fold_checksum_u64(sum)
}

fn fold_checksum(mut sum: u32) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    sum as u16
}

fn fold_checksum_u64(mut sum: u64) -> u16 {
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }

    sum as u16
}

/// يخفض TCP MSS في SYN/SYN-ACK عندما يتجاوز القيمة المطلوبة.
///
/// لا يضيف خيار MSS إذا لم يكن موجودًا؛ لأن إضافة خيار جديد تتطلب
/// تغيير طول الحزمة وTCP Data Offset وإزاحة الحمولة، وهذا يقع خارج
/// مسؤولية التعديل المباشر في Buffer الحالية.
pub fn clamp_tcp_mss(buf: &mut [u8], ihl: usize, max_mss: u16) -> bool {
    if !(IPV4_MIN_HEADER_LEN..=IPV4_MAX_HEADER_LEN).contains(&ihl) {
        return false;
    }

    if !range_is_valid(buf.len(), ihl, IPV4_MIN_HEADER_LEN) {
        return false;
    }

    let flags = buf[ihl + 13];
    if flags & TCP_FLAG_SYN == 0 {
        return false;
    }

    let data_offset = ((buf[ihl + 12] >> 4) as usize) * 4;
    if data_offset < IPV4_MIN_HEADER_LEN {
        return false;
    }

    let Some(end) = ihl.checked_add(data_offset) else {
        return false;
    };

    if end > buf.len() {
        return false;
    }

    let mut offset = ihl + IPV4_MIN_HEADER_LEN;

    while offset < end {
        let kind = buf[offset];

        match kind {
            // End of Option List.
            0 => break,

            // No Operation.
            1 => {
                offset += 1;
                continue;
            }

            _ => {}
        }

        if offset + 1 >= end {
            break;
        }

        let option_len = buf[offset + 1] as usize;
        if option_len < 2 || offset + option_len > end {
            break;
        }

        // MSS Option: Kind = 2, Length = 4, Value = u16.
        if kind == 2 && option_len == 4 {
            let current_mss =
                u16::from_be_bytes([buf[offset + 2], buf[offset + 3]]);

            if current_mss > max_mss {
                buf[offset + 2..offset + 4]
                    .copy_from_slice(&max_mss.to_be_bytes());
                return true;
            }

            // لا يوجد عادةً أكثر من MSS Option واحدة صالحة في الترويسة.
            break;
        }

        offset += option_len;
    }

    false
}

#[inline]
fn read_be_u16(buf: &[u8], offset: usize) -> Option<u16> {
    let bytes = buf.get(offset..offset.checked_add(2)?)?;
    Some(u16::from_be_bytes([bytes[0], bytes[1]]))
}

#[inline]
fn write_be_u16(buf: &mut [u8], offset: usize, value: u16) {
    debug_assert!(range_is_valid(buf.len(), offset, 2));
    buf[offset..offset + 2].copy_from_slice(&value.to_be_bytes());
}

#[inline]
fn range_is_valid(buffer_len: usize, offset: usize, length: usize) -> bool {
    offset
        .checked_add(length)
        .map(|end| end <= buffer_len)
        .unwrap_or(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tcp_packet() -> Vec<u8> {
        let mut packet = vec![0u8; 40];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&40u16.to_be_bytes());
        packet[8] = 64;
        packet[9] = PROTO_TCP;
        packet[12..16].copy_from_slice(&[192, 168, 42, 20]);
        packet[16..20].copy_from_slice(&[1, 1, 1, 1]);
        packet[20..22].copy_from_slice(&51000u16.to_be_bytes());
        packet[22..24].copy_from_slice(&443u16.to_be_bytes());
        packet[32] = 5 << 4;
        packet[33] = TCP_FLAG_SYN;
        packet
    }

    fn udp_quote() -> Vec<u8> {
        let mut quote = vec![0u8; 28];
        quote[0] = 0x45;

        // الحزمة الأصلية كانت أكبر من الاقتباس، وهذا طبيعي داخل ICMP Error.
        quote[2..4].copy_from_slice(&1500u16.to_be_bytes());
        quote[8] = 64;
        quote[9] = PROTO_UDP;
        quote[12..16].copy_from_slice(&[10, 64, 0, 2]);
        quote[16..20].copy_from_slice(&[8, 8, 8, 8]);
        quote[20..22].copy_from_slice(&40000u16.to_be_bytes());
        quote[22..24].copy_from_slice(&53u16.to_be_bytes());
        quote[24..26].copy_from_slice(&8u16.to_be_bytes());
        quote[26..28].copy_from_slice(&0x2468u16.to_be_bytes());
        quote
    }

    #[test]
    fn clamps_tcp_syn_mss_for_wireguard() {
        let mut packet = vec![0u8; 44];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&44u16.to_be_bytes());
        packet[9] = PROTO_TCP;
        packet[20 + 12] = 6 << 4;
        packet[20 + 13] = TCP_FLAG_SYN;

        packet[40] = 2;
        packet[41] = 4;
        packet[42..44].copy_from_slice(&1460u16.to_be_bytes());

        assert!(clamp_tcp_mss(&mut packet, 20, 1380));
        assert_eq!(
            u16::from_be_bytes([packet[42], packet[43]]),
            1380
        );

        // لا نرفع MSS إذا كان أصغر من الحد الجديد.
        assert!(!clamp_tcp_mss(&mut packet, 20, 1400));
        assert_eq!(
            u16::from_be_bytes([packet[42], packet[43]]),
            1380
        );
    }

    #[test]
    fn clamp_rejects_truncated_tcp_options() {
        let mut packet = tcp_packet();
        packet[32] = 15 << 4; // TCP header = 60 bytes, غير موجودة في Buffer.

        assert!(!clamp_tcp_mss(&mut packet, 20, 1380));
    }

    #[test]
    fn parse_ipv4_rejects_invalid_total_length() {
        let mut packet = tcp_packet();
        packet[2..4].copy_from_slice(&100u16.to_be_bytes());

        assert!(parse_ipv4(&packet).is_none());

        packet[2..4].copy_from_slice(&19u16.to_be_bytes());
        assert!(parse_ipv4(&packet).is_none());
    }

    #[test]
    fn parse_l4_rejects_ip_fragments() {
        let mut packet = tcp_packet();
        packet[6..8].copy_from_slice(&0x2000u16.to_be_bytes()); // MF = 1

        let ip = parse_ipv4(&packet).unwrap();
        assert!(parse_l4(&packet, &ip).is_none());
    }

    #[test]
    fn parse_l4_accepts_tcp_and_df_flag() {
        let mut packet = tcp_packet();
        packet[6..8].copy_from_slice(&0x4000u16.to_be_bytes()); // DF = 1

        let ip = parse_ipv4(&packet).unwrap();
        let tcp = parse_l4(&packet, &ip).unwrap();

        assert!(matches!(
            tcp,
            L4Info::Tcp {
                src_port: 51000,
                dst_port: 443,
                flags: TCP_FLAG_SYN,
                ..
            }
        ));
    }

    #[test]
    fn parses_truncated_embedded_packet_inside_icmp_error() {
        // IPv4 + ICMP Error + embedded IPv4 + أول 8 بايت من TCP.
        let mut packet = vec![0u8; 56];
        packet[0] = 0x45;
        packet[2..4].copy_from_slice(&56u16.to_be_bytes());
        packet[9] = PROTO_ICMP;
        packet[20] = ICMP_DESTINATION_UNREACHABLE;
        packet[21] = 4;

        let inner = 28;
        packet[inner] = 0x45;
        packet[inner + 2..inner + 4]
            .copy_from_slice(&1500u16.to_be_bytes());
        packet[inner + 9] = PROTO_TCP;
        packet[inner + 12..inner + 16].copy_from_slice(&[10, 64, 0, 2]);
        packet[inner + 16..inner + 20].copy_from_slice(&[1, 1, 1, 1]);
        packet[inner + 20..inner + 22]
            .copy_from_slice(&40000u16.to_be_bytes());
        packet[inner + 22..inner + 24]
            .copy_from_slice(&443u16.to_be_bytes());

        let outer = parse_ipv4(&packet).unwrap();
        let parsed = parse_l4(&packet, &outer).unwrap();

        assert!(matches!(
            parsed,
            L4Info::IcmpErrorEmbedded {
                inner_proto: NatProto::Tcp,
                inner_src_port: 40000,
                inner_dst_port: 443,
                ..
            }
        ));
    }

    #[test]
    fn checksum_round_trip_produces_zero() {
        let packet = tcp_packet();
        let mut header = packet[..20].to_vec();

        header[10..12].fill(0);
        let checksum = internet_checksum(&header);
        header[10..12].copy_from_slice(&checksum.to_be_bytes());

        assert_eq!(internet_checksum(&header), 0);
    }

    #[test]
    fn internet_checksum_handles_odd_length() {
        let bytes = [0x01, 0x02, 0x03];

        // الكلمات: 0x0102 + 0x0300 = 0x0402.
        assert_eq!(internet_checksum(&bytes), !0x0402u16);
    }

    #[test]
    fn rewrites_embedded_udp_source_and_updates_checksums() {
        let mut quote = udp_quote();
        let old_udp_checksum =
            u16::from_be_bytes([quote[26], quote[27]]);

        let client_ip = Ipv4Addr::new(192, 168, 42, 20);
        let client_port = 51234u16;

        assert!(rewrite_icmp_error_inner(
            &mut quote,
            0,
            20,
            NatProto::Udp,
            client_ip,
            client_port,
        ));

        let expected = update_internet_checksum(
            old_udp_checksum,
            &[
                (0x0A40, 0xC0A8),
                (0x0002, 0x2A14),
                (40000, client_port),
            ],
        );

        assert_eq!(&quote[12..16], &client_ip.octets());
        assert_eq!(&quote[16..20], &[8, 8, 8, 8]);
        assert_eq!(
            u16::from_be_bytes([quote[20], quote[21]]),
            client_port
        );
        assert_eq!(u16::from_be_bytes([quote[22], quote[23]]), 53);
        assert_eq!(
            u16::from_be_bytes([quote[26], quote[27]]),
            expected
        );
        assert_eq!(internet_checksum(&quote[..20]), 0);
    }

    #[test]
    fn rewrites_embedded_udp_destination_for_outbound_icmp_error() {
        let mut quote = udp_quote();
        let upstream_ip = Ipv4Addr::new(10, 10, 0, 8);
        let mapped_port = 45555u16;

        assert!(rewrite_icmp_error_inner_to_upstream(
            &mut quote,
            0,
            20,
            NatProto::Udp,
            upstream_ip,
            mapped_port,
        ));

        // المصدر يبقى عنوان الخادم البعيد.
        assert_eq!(&quote[12..16], &[10, 64, 0, 2]);
        assert_eq!(&quote[16..20], &upstream_ip.octets());

        // في اتجاه الوجهة نعدل المنفذ الثاني لا الأول.
        assert_eq!(u16::from_be_bytes([quote[20], quote[21]]), 40000);
        assert_eq!(
            u16::from_be_bytes([quote[22], quote[23]]),
            mapped_port
        );
        assert_eq!(internet_checksum(&quote[..20]), 0);
    }

    #[test]
    fn leaves_disabled_udp_checksum_at_zero() {
        let mut quote = udp_quote();
        quote[26..28].fill(0);

        assert!(rewrite_icmp_error_inner(
            &mut quote,
            0,
            20,
            NatProto::Udp,
            Ipv4Addr::new(192, 168, 42, 20),
            51234,
        ));

        assert_eq!(&quote[26..28], &[0, 0]);
    }

    #[test]
    fn rejects_out_of_bounds_embedded_rewrite() {
        let mut quote = udp_quote();

        assert!(!rewrite_icmp_error_inner(
            &mut quote,
            20,
            20,
            NatProto::Udp,
            Ipv4Addr::new(192, 168, 42, 20),
            51234,
        ));

        assert!(!rewrite_icmp_error_inner(
            &mut quote,
            usize::MAX,
            20,
            NatProto::Udp,
            Ipv4Addr::new(192, 168, 42, 20),
            51234,
        ));
    }
}
