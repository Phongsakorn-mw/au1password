(() => {
  "use strict";
  if (window.__au1PasskeyInjected) return;
  window.__au1PasskeyInjected = true;

  const credsContainer = navigator.credentials;
  if (!credsContainer || typeof credsContainer.create !== "function" || typeof credsContainer.get !== "function") {
    return;
  }

  const origCreate = credsContainer.create.bind(credsContainer);
  const origGet = credsContainer.get.bind(credsContainer);

  const CHANNEL_REQ = "AU1_WEBAUTHN_REQUEST";
  const CHANNEL_RES = "AU1_WEBAUTHN_RESPONSE";
  const CHANNEL_PING = "AU1_WEBAUTHN_BRIDGE_PING";
  const CHANNEL_READY = "AU1_WEBAUTHN_BRIDGE_READY";
  const REQUEST_TIMEOUT_MS = 180_000;
  const BRIDGE_WAIT_MS = 4_000;

  const pending = new Map();
  let bridgeReady = false;
  const queuedMessages = [];

  function flushQueuedMessages() {
    while (queuedMessages.length > 0) {
      const item = queuedMessages.shift();
      if (!pending.has(item.requestId)) continue;
      clearTimeout(item.waitTimer);
      window.postMessage(item.msg, window.location.origin);
    }
  }

  function toB64Url(buf) {
    if (!buf) return "";
    let bytes;
    if (buf instanceof ArrayBuffer) {
      bytes = new Uint8Array(buf);
    } else if (ArrayBuffer.isView(buf)) {
      bytes = new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
    } else {
      return "";
    }
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }

  function fromB64Url(str) {
    if (!str || typeof str !== "string") return new ArrayBuffer(0);
    const norm = str.replace(/-/g, "+").replace(/_/g, "/");
    const pad = norm.length % 4 ? "=".repeat(4 - (norm.length % 4)) : "";
    const bin = atob(norm + pad);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return bytes.buffer;
  }

  function randomId() {
    const arr = new Uint8Array(16);
    crypto.getRandomValues(arr);
    return toB64Url(arr);
  }

  function serializeCreateOptions(pk) {
    return {
      rp: {
        id: pk.rp?.id || window.location.hostname,
        name: pk.rp?.name || window.location.hostname
      },
      user: {
        id: toB64Url(pk.user?.id),
        name: String(pk.user?.name || ""),
        displayName: String(pk.user?.displayName || pk.user?.name || "")
      },
      challenge: toB64Url(pk.challenge),
      pubKeyCredParams: Array.isArray(pk.pubKeyCredParams)
        ? pk.pubKeyCredParams.map((p) => ({ type: p.type, alg: p.alg }))
        : [{ type: "public-key", alg: -7 }],
      excludeCredentials: Array.isArray(pk.excludeCredentials)
        ? pk.excludeCredentials.map((c) => ({ id: toB64Url(c.id), type: c.type || "public-key" }))
        : [],
      authenticatorSelection: pk.authenticatorSelection || {},
      attestation: pk.attestation || "none",
      timeout: pk.timeout || 60000
    };
  }

  function serializeGetOptions(pk) {
    return {
      rpId: pk.rpId || window.location.hostname,
      challenge: toB64Url(pk.challenge),
      allowCredentials: Array.isArray(pk.allowCredentials)
        ? pk.allowCredentials.map((c) => ({ id: toB64Url(c.id), type: c.type || "public-key" }))
        : [],
      userVerification: pk.userVerification || "preferred",
      timeout: pk.timeout || 60000
    };
  }

  function buildCreateCredential(data) {
    const rawId = fromB64Url(data.rawIdB64u);
    const clientDataJSON = fromB64Url(data.clientDataJSONB64u);
    const attestationObject = fromB64Url(data.attestationObjectB64u);
    const authData = fromB64Url(data.authDataB64u);
    const publicKeySpki = data.publicKeySpkiB64u ? fromB64Url(data.publicKeySpkiB64u) : null;
    const transports = Array.isArray(data.transports) ? data.transports : ["internal", "hybrid"];

    const response = {
      clientDataJSON,
      attestationObject,
      getTransports: () => transports.slice(),
      getAuthenticatorData: () => authData.slice(0),
      getPublicKey: () => (publicKeySpki ? publicKeySpki.slice(0) : null),
      getPublicKeyAlgorithm: () => -7
    };
    if (typeof AuthenticatorAttestationResponse !== "undefined") {
      try { Object.setPrototypeOf(response, AuthenticatorAttestationResponse.prototype); } catch (_) {}
    }

    const cred = {
      id: data.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({ credProps: { rk: true } }),
      toJSON: () => ({
        id: data.id,
        rawId: data.rawIdB64u,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: data.clientDataJSONB64u,
          attestationObject: data.attestationObjectB64u,
          transports: transports.slice(),
          authenticatorData: data.authDataB64u,
          publicKey: data.publicKeySpkiB64u || undefined,
          publicKeyAlgorithm: -7
        },
        clientExtensionResults: { credProps: { rk: true } }
      })
    };
    if (typeof PublicKeyCredential !== "undefined") {
      try { Object.setPrototypeOf(cred, PublicKeyCredential.prototype); } catch (_) {}
    }
    return cred;
  }

  function buildGetCredential(data) {
    const rawId = fromB64Url(data.rawIdB64u);
    const clientDataJSON = fromB64Url(data.clientDataJSONB64u);
    const authenticatorData = fromB64Url(data.authenticatorDataB64u);
    const signature = fromB64Url(data.signatureB64u);
    const userHandle = data.userHandleB64u ? fromB64Url(data.userHandleB64u) : null;

    const response = {
      clientDataJSON,
      authenticatorData,
      signature,
      userHandle
    };
    if (typeof AuthenticatorAssertionResponse !== "undefined") {
      try { Object.setPrototypeOf(response, AuthenticatorAssertionResponse.prototype); } catch (_) {}
    }

    const cred = {
      id: data.id,
      rawId,
      type: "public-key",
      authenticatorAttachment: "platform",
      response,
      getClientExtensionResults: () => ({}),
      toJSON: () => ({
        id: data.id,
        rawId: data.rawIdB64u,
        type: "public-key",
        authenticatorAttachment: "platform",
        response: {
          clientDataJSON: data.clientDataJSONB64u,
          authenticatorData: data.authenticatorDataB64u,
          signature: data.signatureB64u,
          userHandle: data.userHandleB64u || null
        },
        clientExtensionResults: {}
      })
    };
    if (typeof PublicKeyCredential !== "undefined") {
      try { Object.setPrototypeOf(cred, PublicKeyCredential.prototype); } catch (_) {}
    }
    return cred;
  }

  window.addEventListener("message", (event) => {
    if (event.source !== window) return;
    const msg = event.data;
    if (!msg) return;
    if (msg.type === CHANNEL_READY) {
      bridgeReady = true;
      flushQueuedMessages();
      return;
    }
    if (msg.type !== CHANNEL_RES || typeof msg.requestId !== "string") return;
    const entry = pending.get(msg.requestId);
    if (!entry) return;
    pending.delete(msg.requestId);
    clearTimeout(entry.timer);
    entry.resolve(msg);
  });

  // Ping isolated bridge in case it already loaded
  try {
    window.postMessage({ type: CHANNEL_PING }, window.location.origin);
  } catch (_) {}

  function sendBridgeRequest(method, payload, signal) {
    return new Promise((resolve, reject) => {
      if (signal?.aborted) {
        reject(new DOMException("The operation was aborted.", "AbortError"));
        return;
      }
      const requestId = randomId();
      const timer = setTimeout(() => {
        pending.delete(requestId);
        resolve({ fallback: true });
      }, REQUEST_TIMEOUT_MS);

      const onAbort = () => {
        pending.delete(requestId);
        clearTimeout(timer);
        reject(new DOMException("The operation was aborted.", "AbortError"));
      };
      if (signal) {
        signal.addEventListener("abort", onAbort, { once: true });
      }

      pending.set(requestId, {
        timer,
        resolve: (res) => {
          if (signal) signal.removeEventListener("abort", onAbort);
          resolve(res);
        }
      });

      const wireMsg = {
        type: CHANNEL_REQ,
        requestId,
        method,
        payload
      };

      if (bridgeReady) {
        window.postMessage(wireMsg, window.location.origin);
      } else {
        const waitTimer = setTimeout(() => {
          if (!bridgeReady && pending.has(requestId)) {
            const entry = pending.get(requestId);
            pending.delete(requestId);
            clearTimeout(entry.timer);
            entry.resolve({ fallback: true });
          }
        }, BRIDGE_WAIT_MS);
        queuedMessages.push({ requestId, msg: wireMsg, waitTimer });
        try {
          window.postMessage({ type: CHANNEL_PING }, window.location.origin);
        } catch (_) {}
      }
    });
  }

  // This extension cannot give a site a secret of its own (PRF), and a site that asks for one cannot do without it.
  const needsOwnSecret = (options) => Boolean(options.publicKey.extensions?.prf);

  credsContainer.create = async function au1CredentialsCreate(options) {
    if (!options || !options.publicKey || needsOwnSecret(options)) {
      return origCreate(options);
    }
    try {
      const serialized = serializeCreateOptions(options.publicKey);
      const res = await sendBridgeRequest("create", serialized, options.signal);
      if (!res || res.fallback) {
        return origCreate(options);
      }
      if (res.cancelled) {
        throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
      }
      if (res.error) {
        if (res.errorName === "InvalidStateError") {
          throw new DOMException(res.error, "InvalidStateError");
        }
        throw new DOMException(res.error, "NotAllowedError");
      }
      if (res.credential) {
        return buildCreateCredential(res.credential);
      }
      return origCreate(options);
    } catch (err) {
      if (err instanceof DOMException) throw err;
      return origCreate(options);
    }
  };

  credsContainer.get = async function au1CredentialsGet(options) {
    if (!options || !options.publicKey || needsOwnSecret(options)) {
      return origGet(options);
    }
    // Conditional mediation (passkey autofill) falls back silently unless user explicitly invokes modal
    if (options.mediation === "conditional") {
      return origGet(options);
    }
    try {
      const serialized = serializeGetOptions(options.publicKey);
      const res = await sendBridgeRequest("get", serialized, options.signal);
      if (!res || res.fallback) {
        return origGet(options);
      }
      if (res.cancelled) {
        throw new DOMException("The operation either timed out or was not allowed.", "NotAllowedError");
      }
      if (res.error) {
        throw new DOMException(res.error, "NotAllowedError");
      }
      if (res.credential) {
        return buildGetCredential(res.credential);
      }
      return origGet(options);
    } catch (err) {
      if (err instanceof DOMException) throw err;
      return origGet(options);
    }
  };

  if (typeof PublicKeyCredential !== "undefined") {
    const origUvpaa = typeof PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable === "function"
      ? PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable.bind(PublicKeyCredential)
      : null;
    try {
      PublicKeyCredential.isUserVerifyingPlatformAuthenticatorAvailable = async function () {
        if (origUvpaa) {
          try {
            if (await origUvpaa()) return true;
          } catch (_) {}
        }
        return true;
      };
    } catch (_) {}
  }
})();
