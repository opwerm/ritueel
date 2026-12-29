'use strict';
// What the start lets a page with the rules of the app page try. Each function says what it saw, and the program judges it.
window.check = {
  // The whole screen and a new window, right after a click: without one the browser refuses both for another reason.
  screen: async () => {
    const clicked = navigator.userActivation.isActive;
    const full = document.documentElement.requestFullscreen().then(() => true, () => false);
    const opened = window.open('/') !== null;
    return JSON.stringify({ clicked, opened, full: await full, above: typeof documentPictureInPicture !== 'undefined' });
  },

  // WebRTC asks two helpers for its address: one with a packet, one over a connection. A candidate is an address of this
  // computer from which it would speak. It ends when the browser has tried everything, or at the first candidate.
  // Now and then Chrome refuses its own offer ("no identity available"). Nothing has started then, so it tries again.
  webrtc: async (port) => {
    for (let left = 5; ; left--) {
      try {
        return await window.check.connect(port);
      } catch (e) {
        if (left === 0) throw e;
      }
    }
  },
  connect: async (port) => {
    const saw = { candidate: false, asked: false, tried: false };
    const peer = new RTCPeerConnection({
      iceServers: [
        { urls: `stun:127.0.0.1:${port}` },
        { urls: `turn:127.0.0.1:${port}?transport=tcp`, username: 'check', credential: 'check' },
      ],
    });
    const ended = new Promise((end) => {
      // The TCP way goes through the search for names, which fails, and that is the sign of a try. The UDP way must not
      // even begin: a browser that uses it waits some ten seconds for an answer.
      peer.onicecandidateerror = (e) => {
        if (e.url.startsWith('turn:')) saw.tried = true;
        else saw.asked = true;
      };
      setTimeout(() => { saw.asked = true; end(); }, 4000);
      peer.onicecandidate = (e) => {
        if (!e.candidate?.candidate) return;
        saw.candidate = true;
        end();
      };
      peer.onicegatheringstatechange = () => {
        if (peer.iceGatheringState === 'complete') end();
      };
    });
    peer.createDataChannel('check');
    await peer.setLocalDescription();
    await ended;
    peer.close();
    return JSON.stringify(saw);
  },
};
