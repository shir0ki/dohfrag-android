use crate::config::NativeFragmentProfile;

pub struct SniInfo {
    pub hostname: String,
    pub start_offset: usize,
    pub end_offset: usize,
}

pub fn is_tls_client_hello(data: &[u8]) -> bool {
    data.len() >= 6
        && data[0] == 0x16
        && data[1] == 0x03
        && data[2] <= 0x04
        && data[5] == 0x01
}

pub fn find_sni(data: &[u8]) -> Option<SniInfo> {
    if !is_tls_client_hello(data) || data.len() < 43 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32;
    if pos >= data.len() {
        return None;
    }
    let session_id_len = data[pos] as usize;
    pos += 1 + session_id_len;
    if pos + 2 > data.len() {
        return None;
    }
    let cipher_len = read_u16(data, pos);
    pos += 2 + cipher_len;
    if pos + 1 > data.len() {
        return None;
    }
    let comp_len = data[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > data.len() {
        return None;
    }
    let ext_total_len = read_u16(data, pos);
    pos += 2;
    let ext_end = (pos + ext_total_len).min(data.len());

    while pos + 4 <= ext_end {
        let ext_type = read_u16(data, pos);
        let ext_len = read_u16(data, pos + 2);
        pos += 4;
        if pos + ext_len > ext_end {
            break;
        }
        if ext_type == 0x0000 && ext_len >= 5 {
            let list_len = read_u16(data, pos);
            let mut sni_pos = pos + 2;
            let sni_end = (sni_pos + list_len).min(pos + ext_len);
            while sni_pos + 3 <= sni_end {
                let name_type = data[sni_pos];
                let name_len = read_u16(data, sni_pos + 1);
                sni_pos += 3;
                if sni_pos + name_len > sni_end {
                    break;
                }
                if name_type == 0x00 {
                    if let Ok(host) = std::str::from_utf8(&data[sni_pos..sni_pos + name_len]) {
                        return Some(SniInfo {
                            hostname: host.to_string(),
                            start_offset: sni_pos,
                            end_offset: sni_pos + name_len,
                        });
                    }
                }
                sni_pos += name_len;
            }
        }
        pos += ext_len;
    }
    None
}

pub fn fragment_payload(
    payload: &[u8],
    profile: &NativeFragmentProfile,
    sni: Option<&SniInfo>,
) -> Vec<Vec<u8>> {
    let chunk_size = profile.fragment_size.max(1);

    if profile.use_tls_record_split && is_single_complete_tls_record(payload) {
        let ver_major = payload[1];
        let ver_minor = payload[2];
        let body = &payload[5..];
        let sni_range = sni.map(|s| {
            (
                s.start_offset.saturating_sub(5).min(body.len()),
                s.end_offset.saturating_sub(5).min(body.len()),
            )
        });
        let parts = compute_chunks(body, chunk_size, sni_range, profile.split_at_sni);
        return parts
            .into_iter()
            .map(|p| wrap_tls_record(ver_major, ver_minor, &p))
            .collect();
    }

    let sni_range = sni.map(|s| (s.start_offset, s.end_offset));
    compute_chunks(payload, chunk_size, sni_range, profile.split_at_sni)
}

fn compute_chunks(
    body: &[u8],
    chunk_size: usize,
    sni_range: Option<(usize, usize)>,
    split_at_sni: bool,
) -> Vec<Vec<u8>> {
    if !split_at_sni {
        return body.chunks(chunk_size).map(|c| c.to_vec()).collect();
    }
    let Some((sni_start, sni_end)) = sni_range else {
        return body.chunks(chunk_size).map(|c| c.to_vec()).collect();
    };
    if sni_end <= sni_start || sni_end > body.len() {
        return body.chunks(chunk_size).map(|c| c.to_vec()).collect();
    }

    let mut out = Vec::new();
    let first_cut = (sni_start + (chunk_size / 2).max(1)).min(sni_end);
    if first_cut > 0 {
        out.push(body[..first_cut].to_vec());
    }
    let mut cursor = first_cut;
    while cursor < sni_end {
        let next = (cursor + chunk_size).min(sni_end);
        out.push(body[cursor..next].to_vec());
        cursor = next;
    }
    if cursor < body.len() {
        out.push(body[cursor..].to_vec());
    }
    if out.is_empty() {
        out.push(body.to_vec());
    }
    out
}

fn is_single_complete_tls_record(data: &[u8]) -> bool {
    if !is_tls_client_hello(data) {
        return false;
    }
    let rec_len = read_u16(data, 3);
    rec_len > 0 && 5 + rec_len == data.len()
}

fn wrap_tls_record(ver_major: u8, ver_minor: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(5 + body.len());
    out.push(0x16);
    out.push(ver_major);
    out.push(ver_minor);
    out.push(((body.len() >> 8) & 0xFF) as u8);
    out.push((body.len() & 0xFF) as u8);
    out.extend_from_slice(body);
    out
}

fn read_u16(data: &[u8], offset: usize) -> usize {
    ((data[offset] as usize) << 8) | (data[offset + 1] as usize)
}
