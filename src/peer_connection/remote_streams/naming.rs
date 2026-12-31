//! How packets, payload types and interceptors name a stream.

use super::*;

/// The negotiated ids of the header extensions that name a stream; 0 for none.
#[derive(Debug, Default)]
pub(super) struct Names {
    pub(super) mid: u8,
    pub(super) rid: u8,
    pub(super) repaired_rid: u8,
}

impl Names {
    pub(super) fn negotiated(media_engine: &MediaEngine) -> Self {
        let id = |uri: &str| {
            let uri = uri.to_owned();
            match media_engine.get_header_extension_id(RTCRtpHeaderExtensionCapability { uri }) {
                (_, false, false) => 0,
                (id, _, _) => u8::try_from(id).unwrap_or(0),
            }
        };
        Self {
            mid: id(::sdp::extmap::SDES_MID_URI),
            rid: id(::sdp::extmap::SDES_RTP_STREAM_ID_URI),
            repaired_rid: id(::sdp::extmap::SDES_REPAIR_RTP_STREAM_ID_URI),
        }
    }
}

/// The name a packet carries in extension `id`, if any.
pub(super) fn name(header: &rtp::Header, id: u8) -> Option<Bytes> {
    if !header.extension || id == 0 {
        return None;
    }
    header.get_extension(id).filter(|name| !name.is_empty())
}

pub(super) fn codecs_of(
    transceivers: &[RTCRtpTransceiverInternal],
    section: usize,
) -> &[RTCRtpCodecParameters] {
    transceivers
        .get(section)
        .and_then(|transceiver| transceiver.receiver().as_ref())
        .map_or(&[], |receiver| receiver.get_codec_preferences())
}

pub(super) fn is_named(
    transceivers: &[RTCRtpTransceiverInternal],
    section: usize,
    mid: &[u8],
) -> bool {
    transceivers
        .get(section)
        .and_then(|transceiver| transceiver.mid().as_ref())
        .is_some_and(|name| name.as_bytes() == mid)
}

/// The codec of a payload type that carries media. A retransmission or FEC packet (RFC 4588, 5109,
/// 8627) repairs another stream, so it opens none. RED is not among them: it carries the media
/// itself, on the media's SSRC.
pub(super) fn media_codec(
    codecs: &[RTCRtpCodecParameters],
    payload_type: PayloadType,
) -> Option<&RTCRtpCodecParameters> {
    codecs
        .iter()
        .find(|codec| codec.payload_type == payload_type)
        .filter(|codec| {
            !is_repair_codec(&codec.rtp_codec)
                || codec.rtp_codec.mime_type.to_lowercase().ends_with("/red")
        })
}

/// The payload type whose packets RTX payload type `payload_type` retransmits (its `apt=`).
pub(super) fn retransmitted_payload_type(
    codecs: &[RTCRtpCodecParameters],
    payload_type: PayloadType,
) -> Option<PayloadType> {
    codecs
        .iter()
        .filter(|codec| {
            codec.payload_type == payload_type
                && codec
                    .rtp_codec
                    .mime_type
                    .eq_ignore_ascii_case(MIME_TYPE_RTX)
        })
        .find_map(|codec| parse_rtx_apt(&codec.rtp_codec.sdp_fmtp_line))
}

/// What the interceptors are told of a media stream: the stream itself, and each of its repair
/// flows.
///
/// RTX ([RFC 4588]) and FEC (FlexFEC, [RFC 8627]) both repair a media stream from a separate SSRC,
/// and both are described the same way. The association travels on the media stream's entry, and is
/// there in both halves or not at all: a repair SSRC whose payload type was never negotiated cannot
/// be told apart by an interceptor. Each repair flow has an entry of its own too, being an RTP
/// stream with its own sequence numbers, which an interceptor that tracks arrivals has to know.
///
/// [RFC 4588]: https://datatracker.ietf.org/doc/html/rfc4588
/// [RFC 8627]: https://datatracker.ietf.org/doc/html/rfc8627
pub(super) fn stream_infos(
    ssrc: SSRC,
    rtx: Option<SSRC>,
    fec: Option<SSRC>,
    codec: &RTCRtpCodecParameters,
    parameters: &RTCRtpParameters,
) -> Vec<StreamInfo> {
    let rtx = rtx.zip(find_rtx_payload_type(
        codec.payload_type,
        &parameters.codecs,
    ));
    let fec = fec.zip(find_fec_payload_type(&parameters.codecs));
    let info = |ssrc, payload_type, rtx: Option<(SSRC, u8)>, fec: Option<(SSRC, u8)>| {
        create_stream_info(
            ssrc,
            rtx.map(|(ssrc, _)| ssrc),
            fec.map(|(ssrc, _)| ssrc),
            payload_type,
            rtx.map(|(_, payload_type)| payload_type),
            fec.map(|(_, payload_type)| payload_type),
            &codec.rtp_codec,
            &parameters.header_extensions,
        )
    };
    let mut infos = vec![info(ssrc, codec.payload_type, rtx, fec)];
    infos.extend(
        [rtx, fec]
            .into_iter()
            .flatten()
            .map(|(ssrc, payload_type)| info(ssrc, payload_type, None, None)),
    );
    infos
}
