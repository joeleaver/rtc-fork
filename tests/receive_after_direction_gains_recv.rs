//! A transceiver whose direction gains `recv` after it was made receives
//! the far side's track (rinch #3276).
//!
//! Every transceiver has a receiver (W3C webrtc 5.4). Upstream made one only
//! for a direction that already received, so a transceiver made sendonly or
//! inactive had none, and when its direction later included `recv` the
//! remote track had nowhere to land: `start_rtp` skipped it, and the far
//! side's RTP was never bound or surfaced. The common case is a transceiver
//! an answerer makes for a recvonly offer (it is made sendonly): once the
//! offerer starts sending on that section, nothing arrives.

use std::time::Instant;

use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_OPUS, MediaEngine};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::RTCRtpTransceiverDirection::{self, Recvonly, Sendonly, Sendrecv};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use rtc::rtp_transceiver::{RTCRtpReceiverId, RTCRtpTransceiverId, RTCRtpTransceiverInit};

type R = Result<(), Box<dyn std::error::Error>>;

fn audio_track(id: &str, ssrc: u32) -> MediaStreamTrack {
    MediaStreamTrack::new(
        format!("stream-{id}"),
        id.to_owned(),
        format!("track-{id}"),
        RtpCodecKind::Audio,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec: RTCRtpCodec {
                mime_type: MIME_TYPE_OPUS.to_owned(),
                clock_rate: 48000,
                channels: 2,
                sdp_fmtp_line: String::new(),
                rtcp_feedback: vec![],
            },
            ..Default::default()
        }],
    )
}

fn peer() -> Result<RTCPeerConnection, Box<dyn std::error::Error>> {
    let mut me = MediaEngine::default();
    me.register_default_codecs()?;
    Ok(RTCPeerConnectionBuilder::new()
        .with_media_engine(me)
        .build(Instant::now())?)
}

fn negotiate(offerer: &mut RTCPeerConnection, answerer: &mut RTCPeerConnection) -> R {
    let offer = offerer.create_offer(None)?;
    offerer.set_local_description(Instant::now(), offer.clone())?;
    answerer.set_remote_description(Instant::now(), offer)?;
    let answer = answerer.create_answer(None)?;
    answerer.set_local_description(Instant::now(), answer.clone())?;
    offerer.set_remote_description(Instant::now(), answer)?;
    Ok(())
}

fn only_transceiver(pc: &RTCPeerConnection) -> RTCRtpTransceiverId {
    let ids: Vec<_> = pc.get_transceivers().collect();
    assert_eq!(ids.len(), 1, "one transceiver");
    ids[0]
}

fn set_direction(pc: &mut RTCPeerConnection, d: RTCRtpTransceiverDirection) {
    let id = only_transceiver(pc);
    pc.rtp_transceiver(id)
        .expect("the transceiver")
        .set_direction(d);
}

/// The SSRCs the transceiver's receiver expects, as `start_rtp` set them
/// from the remote description (what binds the far side's RTP to it).
fn receiving_ssrcs(pc: &mut RTCPeerConnection) -> Vec<u32> {
    let id = only_transceiver(pc);
    let receiver: Option<RTCRtpReceiverId> =
        pc.rtp_transceiver(id).expect("the transceiver").receiver();
    let Some(receiver) = receiver else {
        return vec![];
    };
    pc.rtp_receiver(receiver)
        .map(|r| r.track().ssrcs().collect())
        .unwrap_or_default()
}

fn direction_and_kind(pc: &mut RTCPeerConnection) -> (RTCRtpTransceiverDirection, RtpCodecKind) {
    let id = only_transceiver(pc);
    let t = pc.rtp_transceiver(id).expect("the transceiver");
    (t.direction(), t.kind())
}

#[test]
fn a_section_the_answerer_made_receives_once_the_offerer_sends() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(audio_track("mic", 1111))?;
    set_direction(&mut a, Recvonly);
    negotiate(&mut a, &mut b)?;
    // The answerer made a transceiver for the section; nothing comes to it.
    assert_eq!(direction_and_kind(&mut b), (Sendonly, RtpCodecKind::Audio));
    assert!(receiving_ssrcs(&mut b).is_empty());

    set_direction(&mut a, Sendrecv);
    negotiate(&mut a, &mut b)?;
    assert!(direction_and_kind(&mut b).0.has_recv());
    assert_eq!(
        receiving_ssrcs(&mut b),
        vec![1111],
        "the answerer's receiver expects the offerer's audio"
    );
    Ok(())
}

/// Every transceiver has a receiver from the start, whatever its direction
/// (W3C webrtc 5.4): here one made sendonly by `add_transceiver_from_kind`.
#[test]
fn a_sendonly_transceiver_has_a_receiver() -> R {
    let mut b = peer()?;
    let send = audio_track("b", 3333).codings().to_vec();
    let id = b.add_transceiver_from_kind(
        RtpCodecKind::Audio,
        Some(RTCRtpTransceiverInit {
            direction: Sendonly,
            streams: vec![],
            send_encodings: send,
        }),
    )?;
    let t = b.rtp_transceiver(id).expect("the transceiver");
    assert_eq!(t.kind(), RtpCodecKind::Audio);
    assert!(
        t.receiver().is_some(),
        "a sendonly transceiver has a receiver"
    );
    Ok(())
}
