// hb web shell: passkeys. The login page's button, and the page that adds a key (hb webshell key add).
(() => {
  "use strict";
  const el = (id) => document.getElementById(id);
  const text = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const bytes = (b64) => Uint8Array.from(atob(b64.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
  const WAIT = 5 * 60 * 1000;
  const say = (message) => { el("key-status").textContent = message; };

  async function post(path, data) {
    const r = await fetch(path, {method: "POST", headers: {"Content-Type": "application/json"},
                                 body: JSON.stringify(data)});
    const answer = await r.json().catch(() => ({}));
    if (!r.ok) throw new Error(answer.error || "The server refused (" + r.status + "). Reload the page.");
    return answer;
  }

  // What to offer first. Windows draws its own window and gets both. Chrome elsewhere counts only the first
  // hint and shows the USB key and the QR code apart; without hints it shows them together.
  const HINTS = /Windows/.test(navigator.userAgent) ? ["security-key", "hybrid"] : [];

  // Any key made for this site: the USB key or phone knows which it has, so the page names none.
  async function sign(begin) {
    const c = await navigator.credentials.get({publicKey: {
      challenge: bytes(begin.challenge), rpId: begin.host, allowCredentials: [], userVerification: "required",
      timeout: WAIT, hints: HINTS}});
    return {id: text(c.rawId), authenticatorData: text(c.response.authenticatorData),
            clientDataJSON: text(c.response.clientDataJSON), signature: text(c.response.signature),
            userHandle: c.response.userHandle ? text(c.response.userHandle) : ""};
  }

  function why(e) {
    if (e.name === "NotAllowedError") return "Cancelled, or it took too long. Try again.";
    if (e.name === "InvalidStateError") return "This key is registered already.";
    if (e.name === "NotSupportedError" || e.name === "ConstraintError")
      return "This key can't be used: it needs FIDO2 and a PIN.";
    return e.message || String(e);
  }

  // One thing at a time: the button rests while its work runs.
  function onClick(button, work) {
    button.addEventListener("click", async () => {
      button.disabled = true;
      say("");
      try { await work(); } catch (e) { say(why(e)); button.disabled = false; }
    });
  }

  if (!window.PublicKeyCredential || !navigator.credentials) {
    say("This browser has no support for keys here.");
    for (const id of ["key-login", "key-make"]) if (el(id)) el(id).disabled = true;
    return;
  }

  if (el("key-login")) {
    onClick(el("key-login"), async () => {
      await post("/login/key", await sign(await post("/login/key/begin", {})));
      location.replace("/");
    });
    return;
  }

  // The link's secret is after the #: out of the address bar and the history at once.
  const link = location.hash.slice(1);
  history.replaceState(null, "", "/key");
  let made = null;
  if (!link) {
    say("Open the whole link that hb webshell key add printed.");
    el("key-make").disabled = true;
  }

  onClick(el("key-make"), async () => {
    const b = await post("/key/begin", {link});
    const c = await navigator.credentials.create({publicKey: {
      challenge: bytes(b.challenge), rp: {id: b.host, name: b.site},
      user: {id: bytes(b.handle), name: b.user, displayName: b.user},
      pubKeyCredParams: [{type: "public-key", alg: -7}], attestation: "none", timeout: WAIT, hints: HINTS,
      excludeCredentials: b.known.map((id) => ({type: "public-key", id: bytes(id)})),
      // a USB key or a phone, not this computer's own store; Windows 11 lists that all the same
      authenticatorSelection: {authenticatorAttachment: "cross-platform", residentKey: "required",
                               requireResidentKey: true, userVerification: "required"}}});
    const key = c.response.getPublicKey && c.response.getPublicKey();
    if (!key) throw new Error("This browser doesn't hand over the public key. Try another one.");
    made = {id: text(c.rawId), publicKey: text(key)};
    el("key-try").disabled = false;
    say("Made. Now try it: the same key once more.");
  });

  onClick(el("key-try"), async () => {
    const answer = await sign(await post("/key/begin", {link}));
    if (answer.id !== made.id) throw new Error("That was another key. Use the one you have just made.");
    const done = await post("/key/done", {link, publicKey: made.publicKey, ...answer});
    // Worked out here, from the key this browser made; the server's word for it must be the same.
    const both = new Uint8Array([...bytes(made.id), ...bytes(made.publicKey)]);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", both)).slice(0, 8);
    const code = [...hash].map((x) => x.toString(16).padStart(2, "0")).join("").match(/.{4}/g).join(" ");
    if (code !== done.code) throw new Error("The server has another key than this browser made. Answer n in the terminal.");
    el("key-code").textContent = code;
    el("key-done").hidden = false;
  });
})();
