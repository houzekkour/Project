// Navigation
document.querySelectorAll(".nav-btn").forEach((btn) => {
  btn.addEventListener("click", () => {
    document.querySelectorAll(".nav-btn").forEach((b) => b.classList.remove("active"));
    document.querySelectorAll(".page").forEach((p) => p.classList.remove("active"));
    btn.classList.add("active");
    document.getElementById("page-" + btn.dataset.page).classList.add("active");
  });
});

async function postJSON(url, body) {
  const res = await fetch(url, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
  });
  const data = await res.json();
  if (!res.ok) throw new Error(data.detail || "Request failed");
  return data;
}

function copyText(text, statusEl) {
  if (!text) return;
  navigator.clipboard.writeText(text).then(() => {
    const prev = statusEl.textContent;
    statusEl.textContent = "Copied to clipboard.";
    statusEl.style.color = "var(--green)";
    setTimeout(() => {
      statusEl.textContent = prev;
      statusEl.style.color = "var(--muted)";
    }, 1800);
  });
}

// 1. Strength Verifier
const strInput = document.getElementById("str-input");
document.getElementById("str-toggle").addEventListener("click", () => {
  strInput.type = strInput.type === "password" ? "text" : "password";
});

function resetStrength() {
  strInput.value = "";
  const label = document.getElementById("str-label");
  label.textContent = "-";
  label.style.color = "var(--text)";
  document.querySelectorAll("#str-segments .seg").forEach((s) => (s.style.background = "var(--subpanel)"));
  document.getElementById("stat-len").textContent = "-";
  document.getElementById("stat-ent").textContent = "-";
  document.getElementById("stat-pool").textContent = "-";
  ["upper", "lower", "digits", "symbols"].forEach((k) => {
    document.getElementById("dist-" + k).style.width = "0%";
    document.getElementById("cnt-" + k).textContent = "0";
  });
  document.getElementById("str-suggestions").innerHTML = "<li>Enter a password and click Analyze.</li>";
}

async function analyzeStrength() {
  const pwd = strInput.value;
  const label = document.getElementById("str-label");
  if (!pwd) {
    label.textContent = "Enter a password";
    label.style.color = "var(--red)";
    return;
  }
  try {
    const res = await postJSON("/api/password/check", { password: pwd });
    const color = res.score <= 1 ? "var(--red)" : res.score === 2 ? "var(--yellow)" : "var(--green)";
    label.textContent = res.strength;
    label.style.color = color;

    document.querySelectorAll("#str-segments .seg").forEach((s, i) => {
      s.style.background = i <= res.score ? color : "var(--subpanel)";
    });

    document.getElementById("stat-len").textContent = res.length;
    document.getElementById("stat-ent").textContent = res.entropy_bits;
    document.getElementById("stat-pool").textContent = res.pool_size;

    const counts = {
      upper: (pwd.match(/[A-Z]/g) || []).length,
      lower: (pwd.match(/[a-z]/g) || []).length,
      digits: (pwd.match(/[0-9]/g) || []).length,
      symbols: (pwd.match(/[^A-Za-z0-9\s]/g) || []).length,
    };
    Object.entries(counts).forEach(([k, v]) => {
      document.getElementById("cnt-" + k).textContent = v;
      document.getElementById("dist-" + k).style.width = Math.round((v / pwd.length) * 100) + "%";
    });

    document.getElementById("str-suggestions").innerHTML = res.suggestions.map((s) => `<li>${s}</li>`).join("");
  } catch (err) {
    label.textContent = err.message;
    label.style.color = "var(--red)";
  }
}

document.getElementById("str-btn").addEventListener("click", analyzeStrength);
document.getElementById("str-clear").addEventListener("click", resetStrength);
strInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") analyzeStrength();
});

// 2. Password Generator
const pwdLen = document.getElementById("pwd-len");
pwdLen.addEventListener("input", () => {
  document.getElementById("pwd-len-val").textContent = pwdLen.value + " chars";
});

document.getElementById("pwd-gen").addEventListener("click", async () => {
  const status = document.getElementById("pwd-status");
  try {
    const res = await postJSON("/api/password/generate", {
      length: parseInt(pwdLen.value, 10),
      use_uppercase: document.getElementById("pwd-upper").checked,
      use_lowercase: document.getElementById("pwd-lower").checked,
      use_digits: document.getElementById("pwd-digits").checked,
      use_symbols: document.getElementById("pwd-symbols").checked,
    });
    document.getElementById("pwd-out").value = res.password;
    status.textContent = `Estimated Entropy: ${res.entropy_bits} bits`;
    status.style.color = "var(--muted)";
  } catch (err) {
    status.textContent = err.message;
    status.style.color = "var(--red)";
  }
});

document.getElementById("pwd-copy").addEventListener("click", () => {
  copyText(document.getElementById("pwd-out").value, document.getElementById("pwd-status"));
});

// 3. Passphrase Generator
const ppWords = document.getElementById("pp-words");
ppWords.addEventListener("input", () => {
  document.getElementById("pp-words-val").textContent = ppWords.value + " words";
});

document.getElementById("pp-gen").addEventListener("click", async () => {
  const status = document.getElementById("pp-status");
  try {
    const res = await postJSON("/api/passphrase/generate", {
      num_words: parseInt(ppWords.value, 10),
      separator: document.getElementById("pp-sep").value,
      capitalize: document.getElementById("pp-cap").checked,
    });
    document.getElementById("pp-out").value = res.passphrase;
    status.textContent = `Estimated Entropy: ${res.entropy_bits} bits (Wordlist: ${res.wordlist_size} words)`;
    status.style.color = "var(--muted)";
  } catch (err) {
    status.textContent = err.message;
    status.style.color = "var(--red)";
  }
});

document.getElementById("pp-copy").addEventListener("click", () => {
  copyText(document.getElementById("pp-out").value, document.getElementById("pp-status"));
});

// 4. Two-Factor Auth
let tfaSecret = "";
let tfaTimerId = null;

function startTfaCountdown(initialRemaining) {
  if (tfaTimerId) clearInterval(tfaTimerId);
  let rem = initialRemaining;
  const update = () => {
    document.getElementById("tfa-timer").textContent = `Expires in ${rem}s`;
    document.getElementById("tfa-bar").style.width = (rem / 30) * 100 + "%";
  };
  update();
  tfaTimerId = setInterval(() => {
    rem = rem > 1 ? rem - 1 : 30;
    update();
  }, 1000);
}

document.getElementById("tfa-setup").addEventListener("click", async () => {
  const account = document.getElementById("tfa-account").value.trim() || "student@univ-ouargla.dz";
  const status = document.getElementById("tfa-status");
  try {
    const res = await postJSON("/api/2fa/setup", { account_name: account });
    tfaSecret = res.secret;
    document.getElementById("tfa-secret").value = res.secret;
    document.getElementById("tfa-code").textContent = res.current_code;
    document.getElementById("tfa-qr").innerHTML = `<img src="data:image/png;base64,${res.qr_code_base64}" alt="TOTP QR Code" />`;
    status.textContent = "";
    startTfaCountdown(res.remaining_seconds);
  } catch (err) {
    status.textContent = err.message;
    status.style.color = "var(--red)";
  }
});

document.getElementById("tfa-copy").addEventListener("click", () => {
  copyText(tfaSecret, document.getElementById("tfa-status"));
});

document.getElementById("tfa-verify-btn").addEventListener("click", async () => {
  const status = document.getElementById("tfa-status");
  if (!tfaSecret) {
    status.textContent = "Generate a TOTP secret first.";
    status.style.color = "var(--red)";
    return;
  }
  try {
    const code = document.getElementById("tfa-verify-input").value.trim();
    const res = await postJSON("/api/2fa/verify", { secret: tfaSecret, code });
    status.textContent = res.message;
    status.style.color = res.valid ? "var(--green)" : "var(--red)";
  } catch (err) {
    status.textContent = err.message;
    status.style.color = "var(--red)";
  }
});

// 5. Breach Checker
const brInput = document.getElementById("br-input");
document.getElementById("br-toggle").addEventListener("click", () => {
  brInput.type = brInput.type === "password" ? "text" : "password";
});

async function checkBreach() {
  const pwd = brInput.value;
  const banner = document.getElementById("br-banner");
  const title = document.getElementById("br-title");
  const sub = document.getElementById("br-sub");
  const btn = document.getElementById("br-btn");

  if (!pwd) {
    banner.className = "banner breached";
    title.textContent = "Please enter a password.";
    title.style.color = "var(--red)";
    return;
  }

  btn.disabled = true;
  banner.className = "banner";
  title.textContent = "Checking Have I Been Pwned...";
  title.style.color = "var(--muted)";
  sub.textContent = "Sending 5-character SHA-1 prefix only.";

  try {
    const res = await postJSON("/api/breach/check", { password: pwd });
    banner.className = res.breached ? "banner breached" : "banner safe";
    title.textContent = res.message;
    title.style.color = res.breached ? "var(--red)" : "var(--green)";
    sub.textContent = res.breached
      ? "This password has appeared in public leaks and should not be used."
      : "No match found for this password's SHA-1 suffix.";
    document.getElementById("br-prefix").textContent = res.hash_prefix;
    document.getElementById("br-count").textContent = res.count.toLocaleString();
  } catch (err) {
    banner.className = "banner breached";
    title.textContent = "Error: " + err.message;
    title.style.color = "var(--red)";
    sub.textContent = "Check your internet connection and try again.";
  } finally {
    btn.disabled = false;
  }
}

document.getElementById("br-btn").addEventListener("click", checkBreach);
brInput.addEventListener("keydown", (e) => {
  if (e.key === "Enter") checkBreach();
});
