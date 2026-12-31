//! The table with what it acts on, without a connection.

use super::*;
use crate::rtp_transceiver::rtp_sender::RtpCodecKind;
use crate::rtp_transceiver::{RTCRtpTransceiverDirection, RTCRtpTransceiverInit};
use interceptor::TaggedPacket;
use shared::error::{Error, Result};
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Remembers what the interceptors were told, and passes no packet on.
#[derive(Clone, Default)]
pub(crate) struct Recorder {
    /// Every binding so far.
    bound: Arc<Mutex<Vec<StreamInfo>>>,
    /// Those not undone since, by SSRC.
    live: Arc<Mutex<BTreeMap<SSRC, StreamInfo>>>,
}

impl Recorder {
    pub(crate) fn bound(&self) -> Vec<SSRC> {
        self.bound.lock().unwrap().iter().map(|i| i.ssrc).collect()
    }

    pub(crate) fn live(&self) -> Vec<SSRC> {
        self.live.lock().unwrap().keys().copied().collect()
    }

    pub(crate) fn info(&self, ssrc: SSRC) -> StreamInfo {
        self.live.lock().unwrap()[&ssrc].clone()
    }
}

impl sansio::Protocol<TaggedPacket, TaggedPacket, ()> for Recorder {
    type Rout = TaggedPacket;
    type Wout = TaggedPacket;
    type Eout = ();
    type Error = Error;
    type Time = Instant;

    fn handle_read(&mut self, _: TaggedPacket) -> Result<()> {
        Ok(())
    }
    fn poll_read(&mut self) -> Option<TaggedPacket> {
        None
    }
    fn handle_write(&mut self, _: TaggedPacket) -> Result<()> {
        Ok(())
    }
    fn poll_write(&mut self) -> Option<TaggedPacket> {
        None
    }
}

impl Interceptor for Recorder {
    fn bind_local_stream(&mut self, _: &StreamInfo) {}
    fn unbind_local_stream(&mut self, _: &StreamInfo) {}
    fn bind_remote_stream(&mut self, info: &StreamInfo) {
        self.bound.lock().unwrap().push(info.clone());
        self.live.lock().unwrap().insert(info.ssrc, info.clone());
    }
    fn unbind_remote_stream(&mut self, info: &StreamInfo) {
        let was = self.live.lock().unwrap().remove(&info.ssrc);
        assert!(was.is_some(), "{} is unbound but was not bound", info.ssrc);
    }
}

pub(crate) fn codec(
    payload_type: PayloadType,
    mime_type: &str,
    fmtp: &str,
) -> RTCRtpCodecParameters {
    RTCRtpCodecParameters {
        rtp_codec: RTCRtpCodec {
            mime_type: mime_type.to_owned(),
            clock_rate: 90_000,
            sdp_fmtp_line: fmtp.to_owned(),
            ..Default::default()
        },
        payload_type,
    }
}

/// VP8 on 96, its retransmissions on 97 and FlexFEC on 98.
pub(crate) fn video_codecs() -> Vec<RTCRtpCodecParameters> {
    vec![
        codec(96, "video/VP8", ""),
        codec(97, MIME_TYPE_RTX, "apt=96"),
        codec(98, "video/flexfec-03", ""),
    ]
}

pub(crate) fn declared(ssrc: SSRC, rtx: Option<SSRC>, fec: Option<SSRC>) -> Declares {
    Declares::Stream { ssrc, rtx, fec }
}

pub(crate) fn layers(rids: &[&str]) -> Declares {
    Declares::Layers(rids.iter().map(|rid| (*rid).to_owned()).collect())
}

/// The ids of the MID and RID header extensions.
const MID: u8 = 1;
const RID: u8 = 2;

pub(crate) fn packet(
    ssrc: SSRC,
    payload_type: PayloadType,
    sequence_number: u16,
    mid: Option<&[u8]>,
    rid: Option<&[u8]>,
) -> rtp::Header {
    let mut header = rtp::Header {
        ssrc,
        payload_type,
        sequence_number,
        ..Default::default()
    };
    for (id, name) in [(MID, mid), (RID, rid)] {
        if let Some(name) = name {
            header
                .set_extension(id, Bytes::copy_from_slice(name))
                .expect("extension");
        }
    }
    header
}

pub(crate) struct Table {
    pub(crate) streams: RemoteStreams,
    pub(crate) transceivers: Vec<RTCRtpTransceiverInternal>,
    pub(crate) media_engine: MediaEngine,
    pub(crate) recorder: Recorder,
    pub(crate) stats: RTCStatsAccumulator,
    /// No offer is open.
    pub(crate) negotiated: bool,
    mids: usize,
}

impl Table {
    /// A receiving section for each list of codecs. Their MIDs are "0", "1" and so on.
    pub(crate) fn new(sections: Vec<Vec<RTCRtpCodecParameters>>) -> Self {
        let mut media_engine = MediaEngine::default();
        for codec in video_codecs() {
            media_engine
                .register_codec(codec, RtpCodecKind::Video)
                .expect("codec");
        }
        for (id, uri) in [
            (MID, ::sdp::extmap::SDES_MID_URI),
            (RID, ::sdp::extmap::SDES_RTP_STREAM_ID_URI),
        ] {
            let capability = RTCRtpHeaderExtensionCapability {
                uri: uri.to_owned(),
            };
            media_engine
                .register_header_extension(capability, RtpCodecKind::Video, None)
                .expect("extension");
            media_engine
                .update_header_extension(u16::from(id), uri, RtpCodecKind::Video)
                .expect("negotiated");
        }
        let mut table = Self {
            streams: RemoteStreams::default(),
            transceivers: vec![],
            media_engine,
            recorder: Recorder::default(),
            stats: RTCStatsAccumulator::new(),
            negotiated: true,
            mids: 0,
        };
        for codecs in sections {
            table.add_section(codecs);
        }
        table
    }

    pub(crate) fn add_section(&mut self, codecs: Vec<RTCRtpCodecParameters>) {
        let mid = self.mids.to_string();
        self.mids += 1;
        self.add_section_named(codecs, mid);
    }

    pub(crate) fn add_section_named(&mut self, codecs: Vec<RTCRtpCodecParameters>, mid: String) {
        let mut transceiver = RTCRtpTransceiverInternal::new(
            RtpCodecKind::Video,
            None,
            RTCRtpTransceiverInit {
                direction: RTCRtpTransceiverDirection::Recvonly,
                streams: vec![],
                send_encodings: vec![],
            },
        );
        transceiver.set_mid(mid).expect("mid");
        let receiver = transceiver.receiver_mut().as_mut().expect("receiver");
        receiver.set_codec_preferences(codecs);
        self.transceivers.push(transceiver);
    }

    fn change<T>(&mut self, f: impl FnOnce(&mut RemoteStreams, &mut Connection<'_>) -> T) -> T {
        f(
            &mut self.streams,
            &mut Connection {
                transceivers: &mut self.transceivers,
                media_engine: &self.media_engine,
                interceptor: &mut self.recorder,
                stats: &mut self.stats,
            },
        )
    }

    /// Applies a description in which each section receives, and names its streams so.
    pub(crate) fn describe(&mut self, sections: Vec<Declares>) {
        self.describe_with(sections.into_iter().map(Some).collect());
    }

    /// The same, with `None` for a section that does not receive. A stopped one may be there still,
    /// when the far side did not know yet.
    pub(crate) fn describe_with(&mut self, sections: Vec<Option<Declares>>) {
        let mut claims = vec![];
        let mut described = vec![];
        for (section, declares) in sections.into_iter().enumerate() {
            let receiver = self.transceivers[section].receiver().as_ref();
            let codecs = receiver.expect("receiver").get_codec_preferences();
            let payload_types = codecs.iter().map(|codec| codec.payload_type).collect();
            let sections = &self.streams.sections;
            let stopped = sections.get(section).is_some_and(|s| s.stopped);
            if !stopped && let Some(Declares::Stream { ssrc, rtx, fec }) = &declares {
                let ssrcs = [Some(*ssrc), *rtx, *fec];
                claims.extend(ssrcs.into_iter().flatten().map(|ssrc| (ssrc, section)));
            }
            described.push(match declares {
                None => Described::default(),
                Some(declares) => Described {
                    receiving: true,
                    declares,
                    payload_types,
                },
            });
        }
        self.change(|streams, c| streams.describe(c, described, &claims));
        self.negotiated = true;
    }

    /// Opens an offer by which the far side may send on these sections.
    pub(crate) fn offer(&mut self, sections: &[usize]) {
        let sections: Vec<_> = sections
            .iter()
            .map(|section| {
                let codecs = codecs_of(&self.transceivers, *section).iter();
                (*section, codecs.map(|codec| codec.payload_type).collect())
            })
            .collect();
        self.streams.offer(&sections);
        self.negotiated = false;
    }

    pub(crate) fn arrive(&mut self, header: &rtp::Header) -> Arrival {
        let negotiated = self.negotiated;
        self.change(|streams, c| streams.arrive(c, header, negotiated))
    }

    /// The section a packet is delivered to.
    pub(crate) fn deliver(&mut self, header: &rtp::Header) -> Option<usize> {
        if self.arrive(header) == Arrival::Late {
            return None;
        }
        let ssrc = self
            .streams
            .retransmitted(&self.transceivers, header.ssrc, header.payload_type)
            .map_or(header.ssrc, |(ssrc, _)| ssrc);
        self.streams.section_of(ssrc)
    }

    pub(crate) fn stop(&mut self, section: usize) {
        self.change(|streams, c| streams.stop(c, section));
    }

    pub(crate) fn remove(&mut self, section: usize) {
        self.stop(section);
        self.transceivers.remove(section);
        self.streams.section_removed(section);
        self.negotiated = true;
    }

    pub(crate) fn close(&mut self) {
        self.change(|streams, c| streams.close(c));
    }

    /// The SSRCs of all entries: media and repair flows.
    pub(crate) fn ssrcs(&self) -> Vec<SSRC> {
        self.streams.streams.keys().copied().collect()
    }
}
