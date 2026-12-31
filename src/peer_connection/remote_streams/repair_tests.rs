//! Repair flows of a received stream. An association that never arrives means the interceptor
//! that repairs silently never binds, which is invisible until recovery quietly does not happen.

use super::test_support::*;
use super::*;

/// The media stream names its repair flows' SSRCs and payload types, RTX and FEC alike, and each
/// flow is bound in its own right.
#[test]
fn a_stream_is_bound_with_its_repair_flows() {
    let mut table = Table::new(vec![video_codecs(), video_codecs()]);
    table.describe(vec![
        declared(1000, Some(2000), Some(3000)),
        declared(1001, Some(2001), None),
    ]);
    table.arrive(&packet(1000, 96, 1, None, None));
    table.arrive(&packet(1001, 96, 1, None, None));
    assert_eq!(table.recorder.bound(), [1000, 2000, 3000, 1001, 2001]);
    let first = table.recorder.info(1000);
    assert_eq!(
        (first.ssrc_rtx, first.payload_type_rtx),
        (Some(2000), Some(97))
    );
    assert_eq!(
        (first.ssrc_fec, first.payload_type_fec),
        (Some(3000), Some(98))
    );
    let second = table.recorder.info(1001);
    assert_eq!(
        (second.ssrc_rtx, second.payload_type_rtx),
        (Some(2001), Some(97))
    );
    assert_eq!((second.ssrc_fec, second.payload_type_fec), (None, None));

    // Once, however many packets arrive; and all are unbound with the section.
    table.arrive(&packet(1000, 96, 2, None, None));
    table.arrive(&packet(2000, 97, 1, None, None));
    assert_eq!(table.recorder.bound().len(), 5);
    table.stop(0);
    assert_eq!(table.recorder.live(), [1001, 2001]);
}

/// Both halves or neither: an SSRC whose payload type was never negotiated is no usable flow.
#[test]
fn a_repair_flow_without_a_payload_type_is_not_reported() {
    let mut table = Table::new(vec![video_codecs()]);
    let mut media_engine = MediaEngine::default();
    media_engine
        .register_codec(
            codec(96, "video/VP8", ""),
            crate::rtp_transceiver::rtp_sender::RtpCodecKind::Video,
        )
        .expect("vp8");
    table.media_engine = media_engine;
    table.describe(vec![declared(1000, Some(2000), Some(3000))]);
    table.arrive(&packet(1000, 96, 1, None, None));
    assert_eq!(table.recorder.bound(), [1000]);
    let media = table.recorder.info(1000);
    assert_eq!((media.ssrc_rtx, media.payload_type_rtx), (None, None));
    assert_eq!((media.ssrc_fec, media.payload_type_fec), (None, None));
}

/// A retransmission resolves to the stream it repairs and to the payload type in its `apt=`, and
/// opens that stream if it is the first to arrive.
#[test]
fn a_retransmission_is_of_the_stream_it_repairs() {
    let mut codecs = video_codecs();
    codecs.extend([
        codec(100, "video/VP9", ""),
        codec(101, MIME_TYPE_RTX, "apt=100"),
        codec(103, MIME_TYPE_RTX, ""),
    ]);
    let mut table = Table::new(vec![codecs.clone(), codecs]);
    table.describe(vec![
        declared(1000, Some(2000), None),
        declared(1001, Some(2001), None),
    ]);
    let of = |table: &Table, ssrc, payload_type| {
        table
            .streams
            .retransmitted(&table.transceivers, ssrc, payload_type)
    };
    assert_eq!(of(&table, 2000, 97), Some((1000, 96)));
    assert_eq!(of(&table, 2001, 101), Some((1001, 100)));
    for (ssrc, payload_type) in [(9999, 97), (1000, 97), (2000, 96), (2000, 99), (2000, 103)] {
        assert_eq!(
            of(&table, ssrc, payload_type),
            None,
            "{ssrc} {payload_type}"
        );
    }

    let Arrival::Opened(opened) = table.arrive(&packet(2001, 97, 1, None, None)) else {
        panic!("the repaired stream opens");
    };
    assert_eq!((opened.section, opened.ssrc), (1, 1001));
}
