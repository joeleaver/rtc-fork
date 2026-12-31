//! The table in a connection: what the application sees of descriptions and packets.

use super::*;
use crate::media_stream::track::MediaStreamTrack;
use crate::peer_connection::configuration::interceptor_registry::configure_simulcast_extension_headers;
use crate::peer_connection::event::RTCPeerConnectionEvent;
use crate::peer_connection::event::track_event::RTCTrackEvent;
use crate::peer_connection::message::RTCMessage;
use crate::peer_connection::message::internal::{
    RTCMessageInternal, RTPMessage, TaggedRTCMessageInternal,
};
use crate::peer_connection::sdp::session_description::RTCSessionDescription;
use crate::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use crate::rtp_transceiver::RTCRtpTransceiverDirection;
use crate::rtp_transceiver::rtp_sender::RtpCodecKind;
use interceptor::Packet;
use sansio::Protocol as _;
use shared::TransportContext;
use std::time::Instant;

fn coding(ssrc: SSRC) -> RTCRtpCodingParameters {
    RTCRtpCodingParameters {
        ssrc: Some(ssrc),
        ..Default::default()
    }
}

/// A peer that sends `tracks`, and one that may receive media already.
fn call(tracks: &[(&str, RtpCodecKind)]) -> (RTCPeerConnection, RTCPeerConnection) {
    let peer = || {
        let mut media_engine = MediaEngine::default();
        media_engine.register_default_codecs().expect("codecs");
        configure_simulcast_extension_headers(&mut media_engine).expect("extensions");
        RTCPeerConnectionBuilder::new()
            .with_media_engine(media_engine)
            .build(Instant::now())
            .expect("peer")
    };
    let (mut a, mut b) = (peer(), peer());
    for (track, kind) in tracks {
        let (mime_type, clock_rate, channels) = match kind {
            RtpCodecKind::Audio => ("audio/opus", 48_000, 2),
            _ => ("video/VP8", 90_000, 0),
        };
        a.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            (*track).to_owned(),
            "label".to_owned(),
            *kind,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: coding(1000),
                codec: RTCRtpCodec {
                    mime_type: mime_type.to_owned(),
                    clock_rate,
                    channels,
                    ..Default::default()
                },
                ..Default::default()
            }],
        ))
        .expect("add_track");
    }
    b.pipeline_context
        .interceptor_handler_context
        .is_dtls_handshake_complete = true;
    (a, b)
}

/// `a`'s offer without its `a=ssrc` lines.
fn undeclared_offer(a: &mut RTCPeerConnection) -> String {
    let offer = a.create_offer(None).expect("offer").sdp;
    offer
        .split_inclusive('\n')
        .filter(|line| !line.starts_with("a=ssrc"))
        .collect()
}

/// `sdp` with `change` made to its media section `at`.
fn with_section(sdp: &str, at: usize, change: impl Fn(&str) -> String) -> String {
    let mut parts: Vec<String> = sdp.split("\nm=").map(str::to_owned).collect();
    parts[at + 1] = change(&parts[at + 1]);
    parts.join("\nm=")
}

/// `b` takes the offer and sets its own answer.
fn answer(b: &mut RTCPeerConnection, sdp: &str) {
    let offer = RTCSessionDescription::offer(sdp.to_owned()).expect("munged offer");
    b.set_remote_description(Instant::now(), offer)
        .expect("remote offer");
    let answer = b.create_answer(None).expect("answer");
    b.set_local_description(Instant::now(), answer)
        .expect("the answer is set");
}

/// The payload type of `mime_type` on a section of `b`.
fn payload_type(b: &RTCPeerConnection, section: usize, mime_type: &str) -> u8 {
    let receiver = b.rtp_transceivers[section].receiver();
    let codecs = receiver.as_ref().expect("receiver").get_codec_preferences();
    codecs
        .iter()
        .find(|codec| codec.rtp_codec.mime_type.eq_ignore_ascii_case(mime_type))
        .expect("negotiated")
        .payload_type
}

/// `b` receives a packet with these header extensions, by their URIs. Returns the track it
/// was delivered to, and the section and track it opened.
fn receive(
    b: &mut RTCPeerConnection,
    ssrc: u32,
    payload_type: u8,
    extensions: &[(&str, &[u8])],
) -> (Option<String>, Option<(usize, String)>) {
    let mut header = rtp::Header {
        payload_type,
        sequence_number: 1,
        ssrc,
        ..Default::default()
    };
    for (uri, value) in extensions {
        let (id, _, _) = b
            .media_engine
            .get_header_extension_id(RTCRtpHeaderExtensionCapability {
                uri: (*uri).to_owned(),
            });
        header
            .set_extension(id as u8, Bytes::copy_from_slice(value))
            .expect("extension");
    }
    b.get_interceptor_handler()
        .handle_read(TaggedRTCMessageInternal {
            now: Instant::now(),
            transport: TransportContext::default(),
            message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(rtp::Packet {
                header,
                payload: Bytes::from_static(&[0xDE, 0xAD]),
            }))),
        })
        .expect("handle_read");
    let delivered = std::iter::from_fn(|| b.poll_read()).find_map(|m| match m.message {
        RTCMessage::RtpPacket(track, _) => Some(track),
        _ => None,
    });
    let opened = std::iter::from_fn(|| b.poll_event()).find_map(|e| match e {
        RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
            Some((init.receiver_id.0, init.track_id))
        }
        _ => None,
    });
    (delivered, opened)
}

const MID: &str = ::sdp::extmap::SDES_MID_URI;
const RID: &str = ::sdp::extmap::SDES_RTP_STREAM_ID_URI;

/// An offer of several sections with `a=msid` and no `a=ssrc` is answered, and each stream
/// opens on the section its MID names, or the only one with its payload type. One that fits
/// no section, or more than one, opens nothing (RFC 8843 9.2; rinch #3989).
#[test]
fn undeclared_streams_open_on_the_section_they_name() {
    let (mut a, mut b) = call(&[
        ("mic", RtpCodecKind::Audio),
        ("camera", RtpCodecKind::Video),
        ("screen", RtpCodecKind::Video),
    ]);
    answer(&mut b, &undeclared_offer(&mut a));
    let (opus, vp8) = (
        payload_type(&b, 0, "audio/opus"),
        payload_type(&b, 1, "video/VP8"),
    );
    let mids: Vec<_> = b
        .rtp_transceivers
        .iter()
        .map(|t| t.mid().clone().expect("mid"))
        .collect();

    let nowhere = None;
    for (ssrc, payload_type, mid, opens) in [
        (1, vp8, None, nowhere),
        (2, vp8, Some("no such section".as_bytes()), nowhere),
        (3, vp8, Some(&[0xFF][..]), nowhere),
        (4, opus, Some(mids[1].as_bytes()), nowhere),
        (5, vp8, Some(mids[2].as_bytes()), Some((2, "screen"))),
        (6, opus, None, Some((0, "mic"))),
        (7, vp8, Some(mids[1].as_bytes()), Some((1, "camera"))),
        // The sender goes on under another SSRC.
        (8, vp8, Some(mids[1].as_bytes()), Some((1, "camera"))),
    ] {
        let extensions: Vec<_> = mid.iter().map(|mid| (MID, *mid)).collect();
        let (delivered, opened) = receive(&mut b, ssrc, payload_type, &extensions);
        assert_eq!(
            delivered.as_deref(),
            opens.map(|(_, track)| track),
            "{ssrc}"
        );
        let opens = opens.map(|(section, track)| (section, track.to_owned()));
        assert_eq!(opened, opens, "{ssrc}");
    }
}

/// Media without a MID is heard while an offer is open, unless that offer adds a section that may
/// be sent the same payload type (rinch #3989).
#[test]
fn an_open_offer_loses_no_media_it_leaves_certain() {
    for (kind, mime_type) in [
        (RtpCodecKind::Audio, "audio/opus"),
        (RtpCodecKind::Video, "video/VP8"),
    ] {
        let (mut a, mut b) = call(&[("track", kind)]);
        answer(&mut b, &undeclared_offer(&mut a));
        let payload_type = payload_type(&b, 0, mime_type);
        let offer = |b: &mut RTCPeerConnection| {
            let offer = b.create_offer(None).expect("offer");
            b.set_local_description(Instant::now(), offer)
                .expect("local offer");
        };
        let track = Some("track".to_owned());
        b.create_data_channel("data", None).expect("channel");
        offer(&mut b);
        assert_eq!(receive(&mut b, 1, payload_type, &[]).0, track, "{kind}");
        let rollback = RTCSessionDescription::rollback(None).expect("rollback");
        b.set_local_description(Instant::now(), rollback)
            .expect("rolled back");

        // A video section takes nothing from the audio one, but it does from another video one.
        b.add_transceiver_from_kind(RtpCodecKind::Video, None)
            .expect("transceiver");
        offer(&mut b);
        let certain = kind == RtpCodecKind::Audio;
        let delivered = receive(&mut b, 2, payload_type, &[]).0;
        assert_eq!(delivered, track.clone().filter(|_| certain), "{kind}");
        assert_eq!(receive(&mut b, 1, payload_type, &[]).0, track, "{kind}");
    }
}

/// What a section has learned outlives a renegotiation and a pause, since the sender does not
/// name the section again. It goes when the section does (rinch #3989).
#[test]
fn a_learned_stream_lasts_as_long_as_its_section() {
    let (mut a, mut b) = call(&[
        ("camera", RtpCodecKind::Video),
        ("screen", RtpCodecKind::Video),
    ]);
    let offer = undeclared_offer(&mut a);
    answer(&mut b, &offer);
    let vp8 = payload_type(&b, 0, "video/VP8");
    let mids: Vec<_> = b
        .rtp_transceivers
        .iter()
        .map(|t| t.mid().clone().expect("mid"))
        .collect();
    let camera = Some("camera".to_owned());
    let screen = Some("screen".to_owned());
    assert_eq!(
        receive(&mut b, 1, vp8, &[(MID, mids[0].as_bytes())]).0,
        camera
    );
    assert_eq!(
        receive(&mut b, 2, vp8, &[(MID, mids[1].as_bytes())]).0,
        screen
    );

    let paused = with_section(&offer, 0, |s| s.replace("a=sendrecv", "a=inactive"));
    assert_ne!(paused, offer);
    for (what, sdp) in [("again", &offer), ("paused", &paused), ("resumed", &offer)] {
        answer(&mut b, sdp);
        if what != "paused" {
            assert_eq!(receive(&mut b, 1, vp8, &[]).0, camera, "{what}");
        }
        assert_eq!(receive(&mut b, 2, vp8, &[]).0, screen, "{what}");
    }

    // The first section is rejected; its SSRC is free for the other.
    let rejected = with_section(&offer, 0, |s| s.replacen("video 9 ", "video 0 ", 1));
    assert_ne!(rejected, offer);
    answer(&mut b, &rejected);
    let counted = |b: &RTCPeerConnection| {
        let streams = &b.pipeline_context.stats.inbound_rtp_streams;
        streams.keys().copied().collect::<Vec<_>>()
    };
    assert_eq!(counted(&b), [2]);
    assert_eq!(receive(&mut b, 2, vp8, &[]).0, screen);
    // Its late packets are nobody's, though the other section is the only one left.
    assert_eq!(receive(&mut b, 1, vp8, &[]), (None, None));
    assert_eq!(
        receive(&mut b, 1, vp8, &[(MID, mids[0].as_bytes())]),
        (None, None)
    );
    assert_eq!(counted(&b), [2]);
    assert_eq!(
        receive(&mut b, 1, vp8, &[(MID, mids[1].as_bytes())]).0,
        screen
    );

    b.close().expect("close");
    for transceiver in &b.rtp_transceivers {
        let receiver = transceiver.receiver().as_ref().expect("receiver");
        assert!(receiver.track().codings().is_empty());
    }
}

/// Two sections whose tracks the description calls the same: the second has an id of its own,
/// and keeps it when the first stops, until it is really given another name (rinch #3989).
#[test]
fn a_track_keeps_its_id_when_the_name_it_shares_is_free() {
    let (mut a, mut b) = call(&[
        ("same", RtpCodecKind::Video),
        ("other", RtpCodecKind::Video),
    ]);
    let offer = a.create_offer(None).expect("offer").sdp;
    let alike = offer.replace("stream other", "stream same");
    assert_ne!(alike, offer);
    let ids = |b: &RTCPeerConnection| {
        [0, 1].map(|section| {
            let receiver = b.rtp_transceivers[section].receiver().as_ref();
            receiver.expect("receiver").track().track_id().clone()
        })
    };
    answer(&mut b, &alike);
    let first = ids(&b);
    assert_eq!(first[0], "same");
    assert_ne!(first[1], "same");
    for sdp in [
        with_section(&alike, 0, |s| s.replace("a=sendrecv", "a=inactive")),
        alike.clone(),
        with_section(&alike, 0, |s| s.replace("stream same", "stream new")),
        with_section(&alike, 0, |s| s.replacen("video 9 ", "video 0 ", 1)),
    ] {
        assert_ne!(sdp, offer);
        answer(&mut b, &sdp);
        assert_eq!(ids(&b)[1], first[1]);
    }
    let renamed = with_section(&offer, 0, |s| s.replacen("video 9 ", "video 0 ", 1));
    answer(&mut b, &renamed);
    assert_eq!(ids(&b)[1], "other");
}

/// A section turns to receiving with the remote offer, but its receiver has
/// no track until the answer is set. Media that arrives in between (the
/// offerer may send at once) opens nothing; the first packet after the
/// answer opens the offered track, once.
#[test]
fn media_before_the_answer_opens_no_stream_and_media_after_it_opens_the_offered_one() {
    for (kind, mime_type, clock_rate, channels) in [
        (RtpCodecKind::Audio, "audio/opus", 48_000, 2),
        (RtpCodecKind::Video, "video/VP8", 90_000, 0),
    ] {
        let peer = || {
            let mut media_engine = MediaEngine::default();
            media_engine.register_default_codecs().expect("codecs");
            RTCPeerConnectionBuilder::new()
                .with_media_engine(media_engine)
                .build(Instant::now())
                .expect("peer")
        };
        let (mut a, mut b) = (peer(), peer());
        let ssrc = 1111;
        a.add_track(MediaStreamTrack::new(
            "stream".to_owned(),
            "track".to_owned(),
            "label".to_owned(),
            kind,
            vec![RTCRtpEncodingParameters {
                rtp_coding_parameters: coding(ssrc),
                codec: RTCRtpCodec {
                    mime_type: mime_type.to_owned(),
                    clock_rate,
                    channels,
                    ..Default::default()
                },
                ..Default::default()
            }],
        ))
        .expect("add_track");
        // Interceptors are bypassed until the handshake is done.
        b.pipeline_context
            .interceptor_handler_context
            .is_dtls_handshake_complete = true;

        // Receive-only first, so the answerer makes the transceiver.
        a.rtp_transceivers[0].set_direction(RTCRtpTransceiverDirection::Recvonly);
        let offer = a.create_offer(None).expect("offer");
        a.set_local_description(Instant::now(), offer.clone())
            .expect("local offer");
        b.set_remote_description(Instant::now(), offer)
            .expect("remote offer");
        let answer = b.create_answer(None).expect("answer");
        b.set_local_description(Instant::now(), answer.clone())
            .expect("local answer");
        a.set_remote_description(Instant::now(), answer)
            .expect("remote answer");

        // Then the offerer turns its sending on.
        a.rtp_transceivers[0].set_direction(RTCRtpTransceiverDirection::Sendrecv);
        let offer = a.create_offer(None).expect("offer");
        b.set_remote_description(Instant::now(), offer)
            .expect("remote offer");
        assert!(b.rtp_transceivers[0].direction().has_recv());

        let payload_type = b.rtp_transceivers[0]
            .receiver()
            .as_ref()
            .expect("receiver")
            .get_codec_preferences()
            .iter()
            .find(|codec| codec.rtp_codec.mime_type.eq_ignore_ascii_case(mime_type))
            .expect("negotiated")
            .payload_type;
        // Feed one packet; what the application then sees: tracks opened,
        // and packets by track and sequence number.
        let arrive = |b: &mut RTCPeerConnection, sequence_number| {
            b.get_interceptor_handler()
                .handle_read(TaggedRTCMessageInternal {
                    now: Instant::now(),
                    transport: TransportContext::default(),
                    message: RTCMessageInternal::Rtp(RTPMessage::Packet(Packet::Rtp(
                        rtp::Packet {
                            header: rtp::Header {
                                payload_type,
                                sequence_number,
                                ssrc,
                                ..Default::default()
                            },
                            payload: Bytes::from_static(&[0xDE, 0xAD]),
                        },
                    ))),
                })
                .expect("handle_read");
            let packets: Vec<_> = std::iter::from_fn(|| b.poll_read())
                .filter_map(|m| match m.message {
                    RTCMessage::RtpPacket(id, packet) => Some((id, packet.header.sequence_number)),
                    _ => None,
                })
                .collect();
            let opened: Vec<_> = std::iter::from_fn(|| b.poll_event())
                .filter_map(|e| match e {
                    RTCPeerConnectionEvent::OnTrack(RTCTrackEvent::OnOpen(init)) => {
                        Some(init.track_id)
                    }
                    _ => None,
                })
                .collect();
            (opened, packets)
        };

        assert_eq!(arrive(&mut b, 1), (vec![], vec![]), "{kind}: early");
        assert!(b.pipeline_context.stats.inbound_rtp_streams.is_empty());

        let answer = b.create_answer(None).expect("answer");
        b.set_local_description(Instant::now(), answer)
            .expect("local answer");
        let track = "track".to_owned();
        assert_eq!(
            arrive(&mut b, 5),
            (vec![track.clone()], vec![(track.clone(), 5)]),
            "{kind}: the first packet after the answer"
        );
        assert_eq!(arrive(&mut b, 6), (vec![], vec![(track, 6)]), "{kind}");
        let receiver = b.rtp_transceivers[0].receiver().as_ref().expect("receiver");
        assert_eq!(receiver.track().kind(), kind);
    }
}
