//! Bounded per-section stream state: which SSRCs a receiver takes as its own.
//!
//! An SSRC is *declared* by the remote description, or *learned* from the packets of a section
//! whose description names none, or names its layers by rid only. The coding parameters and the
//! track's codings hold both kinds, one entry per SSRC in each, and change together here.
//!
//! What was learned stays for as long as the section does (RFC 8843 9.2): a sender names the
//! section and the layer (the MID and RID header extensions) only until the first receiver report,
//! so a stream that was forgotten could not be told apart again. It goes when the transceiver
//! stops, when the description names the section's streams another way, or to make room.

use super::internal::RTCRtpReceiverInternal;
use crate::rtp_transceiver::SSRC;
use crate::rtp_transceiver::rtp_sender::{
    RTCRtpCodec, RTCRtpCodingParameters, RTCRtpEncodingParameters,
};
use crate::statistics::accumulator::RTCStatsAccumulator;
use interceptor::{Interceptor, StreamInfo};

/// How many learned streams a section keeps for each layer (one layer when it has no rids). A
/// sender uses one at a time, and two for a moment when it changes its SSRC (a collision, another
/// source); the rest is room for one that goes back and forth between a few sources.
pub(crate) const MAX_LEARNED_STREAMS: usize = 16;

impl RTCRtpReceiverInternal {
    /// A packet of `ssrc` arrived. The coding parameters are kept in the order their streams were
    /// last heard, the latest at the end, which is what [`Self::learn_stream`] makes room by.
    pub(crate) fn heard(&mut self, ssrc: SSRC) {
        if let Some(at) = self
            .receive_codings
            .iter()
            .position(|coding| coding.ssrc == Some(ssrc))
        {
            self.receive_codings[at..].rotate_left(1);
        }
    }

    /// Takes `ssrc`, which no receiver has yet, as a stream of layer `rid` (empty for a section
    /// without layers). Returns the stream that had to go for it: of a full layer, the one not
    /// heard for the longest time, so never one that is being sent.
    pub(crate) fn learn_stream(
        &mut self,
        rid: &str,
        ssrc: SSRC,
        codec: RTCRtpCodec,
    ) -> Option<RTCRtpCodingParameters> {
        let of_layer = |coding: &RTCRtpCodingParameters| coding.rid == rid;
        let mut coding = RTCRtpCodingParameters {
            rid: rid.to_owned(),
            ..Default::default()
        };
        let mut evicted = None;
        if let Some(at) = self
            .receive_codings
            .iter()
            .position(|coding| of_layer(coding) && coding.ssrc.is_none())
        {
            // The layer as the description gave it, waiting for its first stream.
            coding = self.receive_codings.remove(at);
            self.track.codings_mut().retain(|c| {
                !(c.rtp_coding_parameters.rid == rid && c.rtp_coding_parameters.ssrc.is_none())
            });
        } else if self.receive_codings.iter().filter(|c| of_layer(c)).count() >= MAX_LEARNED_STREAMS
            && let Some(at) = self.receive_codings.iter().position(of_layer)
        {
            let gone = self.receive_codings.remove(at);
            self.track
                .codings_mut()
                .retain(|c| c.rtp_coding_parameters.ssrc != gone.ssrc);
            evicted = Some(gone);
        }
        coding.ssrc = Some(ssrc);
        self.receive_codings.push(coding.clone());
        self.track.codings_mut().push(RTCRtpEncodingParameters {
            rtp_coding_parameters: coding,
            codec,
            ..Default::default()
        });
        evicted
    }

    /// The section's streams of layer `rid`, for a new description that names none for it.
    pub(crate) fn streams_of_layer(&self, rid: &str) -> Vec<RTCRtpCodingParameters> {
        self.receive_codings
            .iter()
            .filter(|coding| coding.rid == rid && coding.ssrc.is_some())
            .cloned()
            .collect()
    }

    /// Drops the streams `keep` refuses, and returns them.
    pub(crate) fn retain_streams(
        &mut self,
        keep: impl Fn(SSRC) -> bool,
    ) -> Vec<RTCRtpCodingParameters> {
        let goes = |coding: &RTCRtpCodingParameters| coding.ssrc.is_some_and(|ssrc| !keep(ssrc));
        let (gone, kept) = std::mem::take(&mut self.receive_codings)
            .into_iter()
            .partition(|coding| goes(coding));
        self.receive_codings = kept;
        self.track
            .codings_mut()
            .retain(|coding| !goes(&coding.rtp_coding_parameters));
        gone
    }
}

/// The SSRCs of a stream: its own and those of its repair flows.
pub(crate) fn ssrcs_of(coding: &RTCRtpCodingParameters) -> impl Iterator<Item = SSRC> + use<> {
    [
        coding.ssrc,
        coding.rtx.as_ref().map(|rtx| rtx.ssrc),
        coding.fec.as_ref().map(|fec| fec.ssrc),
    ]
    .into_iter()
    .flatten()
}

/// Lets go of what the interceptors keep for `ssrc`, whether or not they were ever told of it.
/// They know a remote stream by its SSRC alone.
pub(crate) fn unbind_ssrc(interceptor: &mut dyn Interceptor, ssrc: SSRC) {
    interceptor.unbind_remote_stream(&StreamInfo {
        ssrc,
        ..Default::default()
    });
}

/// Lets go of everything kept for streams that no receiver has any more.
pub(crate) fn forget_streams(
    gone: &[RTCRtpCodingParameters],
    interceptor: &mut dyn Interceptor,
    stats: &mut RTCStatsAccumulator,
) {
    for ssrc in gone.iter().flat_map(ssrcs_of) {
        unbind_ssrc(interceptor, ssrc);
        stats.remove_inbound_rtp_stream(ssrc);
    }
}
