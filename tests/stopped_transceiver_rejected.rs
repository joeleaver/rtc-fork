//! A stopped transceiver's m-section is offered and answered with port 0
//! and left out of the BUNDLE group (RFC 8829/9429, 5.2.2 and 5.3.1), so the
//! far side stops its transceiver and ends the track it received. Before,
//! it kept its transport (port 9) with only `a=inactive`, which the far
//! side cannot tell from a pause.

use std::time::Instant;

use rtc::media_stream::MediaStreamTrack;
use rtc::peer_connection::configuration::media_engine::{MIME_TYPE_VP8, MediaEngine};
use rtc::peer_connection::event::RTCPeerConnectionEvent;
use rtc::peer_connection::sdp::RTCSessionDescription;
use rtc::peer_connection::transport::{CandidateConfig, CandidateHostConfig, RTCIceCandidate};
use rtc::peer_connection::{RTCPeerConnection, RTCPeerConnectionBuilder};
use rtc::rtp_transceiver::RTCRtpTransceiverDirection::{self, Inactive, Recvonly, Sendonly};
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

fn first_stopped(pc: &mut RTCPeerConnection) -> bool {
    let id = pc.get_transceivers().next().expect("a transceiver");
    pc.rtp_transceiver(id).expect("the transceiver").stopped()
}

/// The SDP's m-sections, each as its own text.
fn section_texts(sdp: &str) -> Vec<String> {
    sdp.split("\r\nm=")
        .skip(1)
        .map(|m| format!("m={m}"))
        .collect()
}

/// The section without its `a=inactive` line, as a browser writes a
/// rejected section (no direction attribute).
fn without_direction(section: &str) -> String {
    section
        .split("\r\n")
        .filter(|l| *l != "a=inactive")
        .collect::<Vec<_>>()
        .join("\r\n")
}

fn first_current(pc: &mut RTCPeerConnection) -> RTCRtpTransceiverDirection {
    let id = pc.get_transceivers().next().expect("a transceiver");
    pc.rtp_transceiver(id)
        .expect("the transceiver")
        .current_direction()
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
    assert!(first_stopped(&mut b), "the far transceiver is stopped");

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

/// A browser's rejected section: port 0 and no direction attribute. It
/// stops the answerer's transceiver for that mid, and the answer rejects
/// it in place (the same m-lines, in order).
#[test]
fn a_port_0_section_without_a_direction_stops_the_answerers_transceiver() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("one", 1111))?;
    a.add_track(video_track("two", 2222))?;
    negotiate(&mut a, &mut b)?;

    stop_first(&mut a)?;
    let offer = a.create_offer(None)?;
    // As a browser writes it: no `a=inactive` in the rejected section.
    let first = &section_texts(&offer.sdp)[0];
    assert!(first.starts_with("m=video 0 "), "{first}");
    let bare = without_direction(first);
    assert_ne!(&bare, first, "the section had a direction to remove");
    let sdp = offer.sdp.replacen(first.as_str(), &bare, 1);
    a.set_local_description(Instant::now(), offer)?;
    b.set_remote_description(Instant::now(), RTCSessionDescription::offer(sdp)?)?;
    assert!(
        first_stopped(&mut b),
        "the answerer's transceiver is stopped"
    );

    let answer = b.create_answer(None)?;
    let (secs, _) = sections(&answer);
    assert_eq!(
        secs.len(),
        2,
        "every offered m-line is answered: {}",
        answer.sdp
    );
    assert_eq!(secs[0].1, 0, "{}", answer.sdp);
    assert_ne!(secs[1].1, 0);
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;
    Ok(())
}

/// A transceiver stopped before it was ever negotiated is still offered
/// (it has a mid), on port 0; a peer with no transceiver for it answers
/// with a rejected section of its own, keeping the m-line count.
#[test]
fn a_rejected_section_with_no_transceiver_is_answered_rejected() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("gone", 4444))?;
    a.add_track(video_track("kept", 5555))?;
    stop_first(&mut a)?;
    let offer = a.create_offer(None)?;
    let (offered, _) = sections(&offer);
    assert_eq!(offered.len(), 2, "{}", offer.sdp);
    assert_eq!(offered[0].1, 0, "{}", offer.sdp);

    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    let (secs, bundle) = sections(&answer);
    assert_eq!(secs.len(), 2, "{}", answer.sdp);
    assert_eq!(secs[0], (offered[0].0.clone(), 0), "{}", answer.sdp);
    assert_ne!(secs[1].1, 0);
    assert_eq!(bundle, vec![secs[1].0.clone()]);
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;
    Ok(())
}

/// The answerer stops its transceiver: its answer rejects the section, and
/// that stops the offerer's transceiver too (5.11).
#[test]
fn an_answer_rejecting_a_section_stops_the_offerers_transceiver() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("one", 1111))?;
    a.add_track(video_track("two", 2222))?;
    negotiate(&mut a, &mut b)?;

    stop_first(&mut b)?;
    let offer = a.create_offer(None)?;
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    assert_eq!(sections(&answer).0[0].1, 0, "{}", answer.sdp);
    // As a browser writes it: no direction, so only the port says it.
    let first = &section_texts(&answer.sdp)[0];
    let sdp = answer
        .sdp
        .replacen(first.as_str(), &without_direction(first), 1);
    b.set_local_description(Instant::now(), answer)?;
    assert!(!first_stopped(&mut a));
    a.set_remote_description(Instant::now(), RTCSessionDescription::answer(sdp)?)?;
    assert!(
        first_stopped(&mut a),
        "the offerer's transceiver is stopped"
    );
    Ok(())
}

/// With the first section stopped, the candidates go on the first live
/// one (the BUNDLE tag), in the offer and in `local_description()`.
#[test]
fn candidates_go_on_the_first_live_section() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("one", 1111))?;
    a.add_track(video_track("two", 2222))?;
    negotiate(&mut a, &mut b)?;
    let host = CandidateHostConfig {
        base_config: CandidateConfig {
            network: "udp".to_owned(),
            address: "192.0.2.1".to_owned(),
            port: 50000,
            component: 1,
            ..Default::default()
        },
        ..Default::default()
    }
    .new_candidate_host()?;
    a.add_local_candidate(RTCIceCandidate::from(&host).to_json()?)?;

    stop_first(&mut a)?;
    let offer = a.create_offer(None)?;
    let secs = section_texts(&offer.sdp);
    assert!(!secs[0].contains("a=candidate"), "{}", offer.sdp);
    assert!(secs[1].contains("a=candidate"), "{}", offer.sdp);
    a.set_local_description(Instant::now(), offer)?;
    let local = a.local_description().expect("a local description");
    let secs = section_texts(&local.sdp);
    assert!(!secs[0].contains("a=candidate"), "{}", local.sdp);
    assert!(secs[1].contains("a=candidate"), "{}", local.sdp);
    Ok(())
}

/// `inactive` is a direction, not a stop: a section offered inactive keeps
/// both transceivers, is answered on a live port, and comes back to
/// sendrecv on the next offer.
#[test]
fn an_inactive_section_is_not_stopped_and_comes_back() -> R {
    let (mut a, mut b) = (peer()?, peer()?);
    a.add_track(video_track("one", 1111))?;
    negotiate(&mut a, &mut b)?;

    let id = a.get_transceivers().next().expect("a transceiver");
    a.rtp_transceiver(id)
        .expect("the transceiver")
        .set_direction(Inactive);
    let offer = a.create_offer(None)?;
    assert!(offer.sdp.contains("a=inactive"), "{}", offer.sdp);
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    assert!(
        !first_stopped(&mut b),
        "inactive does not stop the answerer's"
    );
    let answer = b.create_answer(None)?;
    assert_ne!(sections(&answer).0[0].1, 0, "{}", answer.sdp);
    let first = &section_texts(&answer.sdp)[0];
    assert!(
        first.contains("a=inactive"),
        "inactive is answered inactive: {first}"
    );
    while b.poll_event().is_some() {}
    b.set_local_description(Instant::now(), answer.clone())?;
    // Its answer is what it should be: no negotiation is needed (W3C
    // 4.7.3, 5.3.2 compares with the intersected direction).
    let mut needed = 0;
    while let Some(event) = b.poll_event() {
        if matches!(event, RTCPeerConnectionEvent::OnNegotiationNeededEvent) {
            needed += 1;
        }
    }
    assert_eq!(needed, 0, "the answerer needs no new negotiation");
    a.set_remote_description(Instant::now(), answer)?;
    assert!(!first_stopped(&mut a), "nor the offerer's");
    assert_eq!(first_current(&mut a), Inactive);
    assert_eq!(first_current(&mut b), Inactive);

    a.rtp_transceiver(id)
        .expect("the transceiver")
        .set_direction(RTCRtpTransceiverDirection::Sendrecv);
    let offer = a.create_offer(None)?;
    assert!(offer.sdp.contains("a=sendrecv"), "{}", offer.sdp);
    a.set_local_description(Instant::now(), offer.clone())?;
    b.set_remote_description(Instant::now(), offer)?;
    let answer = b.create_answer(None)?;
    assert_ne!(sections(&answer).0[0].1, 0, "{}", answer.sdp);
    assert!(!answer.sdp.contains("a=inactive"), "{}", answer.sdp);
    b.set_local_description(Instant::now(), answer.clone())?;
    a.set_remote_description(Instant::now(), answer)?;
    assert!(!first_stopped(&mut a) && !first_stopped(&mut b));
    assert_eq!(first_current(&mut a), Sendonly);
    assert_eq!(first_current(&mut b), Recvonly);
    Ok(())
}
