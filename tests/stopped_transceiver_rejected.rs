//! A stopped transceiver's m-section is offered and answered with port 0
//! and left out of the BUNDLE group (RFC 8829/9429, 5.2.2 and 5.3.1), so the
//! far side stops its transceiver and ends the track it received. Before,
//! it kept its transport (port 9) with only `a=inactive`, which the far
//! side cannot tell from a pause.

use std::time::Instant;

use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters, RtpCodecKind,
};
use sansio::Protocol;

type R = Result<(), Box<dyn std::error::Error>>;

fn video_track(id: &str, ssrc: u32) -> MediaStreamTrack {
    MediaStreamTrack::new(
        format!("stream-{id}"),
        id.to_owned(),
        format!("track-{id}"),
        RtpCodecKind::Video,
        vec![RTCRtpEncodingParameters {
            rtp_coding_parameters: RTCRtpCodingParameters {
                ssrc: Some(ssrc),
                ..Default::default()
            },
            codec: RTCRtpCodec {
                mime_type: MIME_TYPE_VP8.to_owned(),
                clock_rate: 90000,
                channels: 0,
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

/// Each m-section's (mid, port), and the BUNDLE group's mids.
fn sections(sdp: &RTCSessionDescription) -> (Vec<(String, u16)>, Vec<String>) {
    let parsed = sdp.unmarshal().expect("parse SDP");
    let sections = parsed
        .media_descriptions
        .iter()
        .map(|m| {
            let mid = m.attribute("mid").flatten().unwrap_or_default().to_owned();
            (mid, m.media_name.port.value as u16)
        })
        .collect();
    let bundle = parsed
        .attribute("group")
        .map(|g| {
            g.split_whitespace()
                .skip(1)
                .map(str::to_owned)
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();
    (sections, bundle)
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

fn stop_first(pc: &mut RTCPeerConnection) -> R {
    let id = pc.get_transceivers().next().expect("a transceiver");
    pc.rtp_transceiver(id).expect("the transceiver").stop()?;
    Ok(())
}

#[test]
fn a_stopped_transceiver_is_offered_and_answered_with_port_0_outside_the_bundle() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("one", 1111))?;
    a.add_track(video_track("two", 2222))?;
    negotiate(&mut a, &mut b)?;

    stop_first(&mut a)?;
    let offer = a.create_offer(None)?;
    let (secs, bundle) = sections(&offer);
    assert_eq!(secs.len(), 2, "{secs:?}");
    let (stopped, live) = (&secs[0], &secs[1]);
    assert_eq!(
        stopped.1, 0,
        "the stopped section is rejected: {}",
        offer.sdp
    );
    assert!(!stopped.0.is_empty(), "it keeps its mid");
    assert_ne!(live.1, 0, "the live section keeps its port");
    assert_eq!(bundle, vec![live.0.clone()], "only the live one is bundled");

    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    let (secs, bundle) = sections(&answer);
    assert_eq!(secs[0].1, 0, "the answer rejects it too: {}", answer.sdp);
    assert_ne!(secs[1].1, 0);
    assert_eq!(bundle, vec![secs[1].0.clone()]);
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;

    // A later offer still rejects it.
    let again = a.create_offer(None)?;
    assert_eq!(sections(&again).0[0].1, 0);

    a.close()?;
    b.close()?;
    Ok(())
}

/// The only m-section stopped: nothing left to bundle, and the offer and
/// answer still apply.
#[test]
fn stopping_the_only_transceiver_rejects_its_section_and_negotiates() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("only", 3333))?;
    negotiate(&mut a, &mut b)?;

    stop_first(&mut a)?;
    let offer = a.create_offer(None)?;
    let (secs, bundle) = sections(&offer);
    assert_eq!(secs.len(), 1);
    assert_eq!(secs[0].1, 0, "{}", offer.sdp);
    assert!(bundle.is_empty(), "{bundle:?}");
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    assert_eq!(sections(&answer).0[0].1, 0, "{}", answer.sdp);
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;

    a.close()?;
    b.close()?;
    Ok(())
}
