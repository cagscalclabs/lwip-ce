// Browser installer for lwIP-CE: sends the newest release to a TI-84 Plus CE
// over WebUSB and starts its installer program.
//
// The documentation workflow puts two things next to this file:
//   installer/release/  the release's calculator files and manifest.json
//                       (tools/web-installer/fetch_release.py)
//   installer/          lwip-installer.mjs/.wasm, tilibs built for the browser
//                       (tools/web-installer/build.sh)
const TI_VENDOR = 0x0451;
const TI_CE_PRODUCT = 0xe008;
// OS 5.5 and newer refuse to run assembly programs without a jailbreak.
const ASM_BLOCKED_FROM = [5, 5];
// A link timeout or read/write error is often transient (the calculator was
// busy or the cable hiccuped). Steps that are safe to repeat get this many
// attempts in all, this far apart, with the link closed and reopened between.
const RETRY_ATTEMPTS = 3;
const RETRY_DELAY_MS = 10000;
// The readiness step between actions waits longer and treats every link error
// as transient: the calculator stops answering while it garbage collects
// (minutes on a full Archive) or while the installer program runs.
const READY_ATTEMPTS = 100;
const READY_DELAY_MS = 3000;
// After the installer program starts, the calculator answers again as soon as
// it finishes: 3 tries 15 s apart (45 s) before the install is called failed.
const FINAL_READY_ATTEMPTS = 3;
const FINAL_READY_DELAY_MS = 15000;

const $ = (id) => document.getElementById(id);
const button = $("inst-start");
const status = $("inst-status");
const summary = $("inst-release");
const progress = $("inst-progress");
const log = $("inst-log");
const details = $("inst-details");
const base = new URL("installer/", import.meta.url);

let manifest;
let module;
let busy = false;

function say(text, kind = "") {
  status.textContent = text;
  status.className = kind ? `tool-status ${kind}` : "tool-status";
}

function note(line) {
  log.textContent += line + "\n";
  log.scrollTop = log.scrollHeight;
}

function kib(bytes) {
  return `${Math.round(bytes / 1024)} KB`;
}

function osAtLeast(version, minimum) {
  const parts = (version.match(/^(\d+)\.(\d+)/) ?? []).slice(1).map(Number);
  if (parts.length < 2) return false;
  return parts[0] !== minimum[0] ? parts[0] > minimum[0] : parts[1] >= minimum[1];
}

function compareVersions(left, right) {
  const parse = (value) => {
    const match = value.match(/^v?(\d+)\.(\d+)\.(\d+)$/);
    if (!match) throw new Error(`Unrecognized lwIP-CE version: ${value}`);
    return match.slice(1).map(Number);
  };
  const a = parse(left);
  const b = parse(right);
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return a[i] < b[i] ? -1 : 1;
  }
  return 0;
}

// The module's threads need SharedArrayBuffer, so the page must be cross-origin
// isolated. coi-sw.js adds the headers for this page only; on the first visit
// the page has to load once more under the worker.
async function isolate() {
  if (window.crossOriginIsolated) return true;
  if (!("serviceWorker" in navigator)) return false;
  // Service worker scopes are directory based, so register at the docs root
  // and let coi-sw.js add headers only to getting-started.html.
  const scope = new URL(".", document.baseURI).pathname;
  const registration = await navigator.serviceWorker.register(new URL("coi-sw.js", document.baseURI), { scope });
  await navigator.serviceWorker.ready;
  if (registration.active && !sessionStorage.getItem("lwip-coi-reload")) {
    sessionStorage.setItem("lwip-coi-reload", "1");
    location.reload();
    return new Promise(() => {});
  }
  return false;
}

const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

// A link call that gets no answer and makes no transfer progress for this long
// is aborted. The cable's own 5 s timeout cannot do it in the browser: the
// WebUSB backend of libusb cannot cancel a transfer, so a read or write the
// calculator never answers (for example while it garbage collects) would wait
// forever. Closing the USBDevice from here aborts its pending transfers, the
// call returns with an error, and the step's own retry takes over.
const LINK_TIMEOUT_MS = 5000;
// After that abort, how long the call gets to unwind before the link is
// declared unrecoverable for this page load.
const LINK_ABORT_GRACE_MS = 5000;
// Error number reported for an aborted call: the cable timeout, so retryable().
const LINK_TIMEOUT_ERROR = 4;

let linkWedged = false;

async function abortUsbTransfers() {
  const devices = await navigator.usb.getDevices().catch(() => []);
  await Promise.all(devices
    .filter((d) => d.vendorId === TI_VENDOR && d.productId === TI_CE_PRODUCT && d.opened)
    .map((d) => d.close().catch(() => {})));
}

const progressCount = () => (module._lw_progress_cnt ? module._lw_progress_cnt() : 0);

async function call(name, returnType = "number", argTypes = [], args = []) {
  if (linkWedged) {
    throw new Error("The USB link stopped responding. Unplug the calculator, plug it back in, " +
      "and reload this page to try again.");
  }
  const pending = module.ccall(name, returnType, argTypes, args, { async: true })
    .then((value) => ({ value }), (error) => ({ error }));
  let seen = progressCount();
  let quietSince = Date.now();
  for (;;) {
    const done = await Promise.race([pending, sleep(250).then(() => null)]);
    if (done) {
      if (done.error) throw done.error;
      return done.value;
    }
    const now = progressCount();
    if (now !== seen) {
      seen = now;
      quietSince = Date.now();
    } else if (Date.now() - quietSince >= LINK_TIMEOUT_MS) {
      break;
    }
  }

  note(`${name}: no answer from the calculator in ${LINK_TIMEOUT_MS / 1000} s; aborting the USB transfer.`);
  linkOpen = false;
  await abortUsbTransfers();
  const unwound = await Promise.race([pending, sleep(LINK_ABORT_GRACE_MS).then(() => null)]);
  if (!unwound) {
    linkWedged = true;
    throw new Error("The USB link stopped responding. Unplug the calculator, plug it back in, " +
      "and reload this page to try again.");
  }
  throw new LinkError(`No answer from the calculator within ${LINK_TIMEOUT_MS / 1000} s ` +
    `(error ${LINK_TIMEOUT_ERROR}).`, LINK_TIMEOUT_ERROR);
}

// An error from the transfer library; code is its error number.
class LinkError extends Error {
  constructor(message, code) {
    super(message);
    this.code = code;
  }
}

function linkError(err, prefix, fallback) {
  const text = module.ccall("lw_error", "string", ["number"], [err]);
  return new LinkError(text ? `${prefix}${text} (error ${err})` : fallback, err);
}

async function check(name, argTypes = [], args = []) {
  const err = await call(name, "number", argTypes, args);
  if (err) throw linkError(err, "", `${name} failed with error ${err}.`);
}

// The errors installer_bridge.cpp's retryable() also waits out: calculator
// not ready or busy, and cable read/write errors and timeouts.
function retryable(e) {
  const err = e instanceof LinkError ? e.code : 0;
  return err === 257 || err === 269 || (err >= 3 && err <= 6);
}


let linkOpen = false;

async function openLink() {
  await check("lw_open");
  linkOpen = true;
}

async function closeLink() {
  linkOpen = false;
  if (!linkWedged) await call("lw_close").catch(() => {});
}

// Runs step (which must be safe to repeat), retrying a transient link error
// attempts times in all. Before each retry the link is closed, and it is
// reopened after the wait, so a wedged USB session starts fresh. anyLinkError
// treats every link error as transient, not only retryable() ones.
async function withRetry(what, step,
  { attempts = RETRY_ATTEMPTS, delay = RETRY_DELAY_MS, anyLinkError = false, quiet = false } = {}) {
  for (let attempt = 1; ; attempt++) {
    try {
      if (!linkOpen) await openLink();
      return await step();
    } catch (e) {
      const transient = anyLinkError ? e instanceof LinkError : retryable(e);
      if (attempt >= attempts || !transient) {
        if (e instanceof LinkError && !e.message.startsWith(what)) {
          throw new LinkError(`${what} failed: ${e.message}`, e.code);
        }
        throw e;
      }
      if (!quiet || attempt === 1) {
        note(`${what}: ${e.message}`);
        note(quiet ? `Retrying every ${delay / 1000} s (up to ${attempts} attempts)…`
          : `Retrying in ${delay / 1000} s (attempt ${attempt + 1} of ${attempts})…`);
      }
      if (!quiet) {
        say(`${what} failed; retrying in ${delay / 1000} s (attempt ${attempt + 1} of ${attempts})…`);
      }
      await closeLink();
      await sleep(delay);
    }
  }
}

// The readiness step run between actions, with its own (longer) retry.
async function isReady(what = "Waiting for the calculator",
  { attempts = READY_ATTEMPTS, delay = READY_DELAY_MS } = {}) {
  await withRetry(what, () => check("lw_ready"), { attempts, delay, anyLinkError: true, quiet: true });
}

// The installed lwIP-CE Application: {installed, version}.
async function installedVersion() {
  return withRetry("Checking the installed version", async () => {
    const result = JSON.parse((await call("lw_installed_app_info_json", "string")) ?? "{}");
    if (result.error) {
      throw linkError(result.error, "Could not check the installed lwIP-CE version: ",
        `Could not check the installed lwIP-CE version (error ${result.error}).`);
    }
    return result;
  });
}

// Starts GarbageCollect, retried only while no keypress could have started a
// collection. It does not wait for the collection to finish: the readiness
// step after it does.
async function garbageCollect() {
  await withRetry("Starting garbage collection", async () => {
    const err = await call("lw_garbage_collect");
    // 0: started. < 0: the Yes keypress went unanswered, so collection may be
    // running; pressing the keys again could land on it. Let isReady decide.
    if (err < 0) note(`The Yes keypress was not acknowledged (error ${-err}); waiting for the calculator.`);
    if (err > 0) throw linkError(err, "", `lw_garbage_collect failed with error ${err}.`);
  });
}

async function loadModule() {
  if (module) return;
  note("Loading the transfer library…");
  const { default: createInstaller } = await import(new URL("lwip-installer.mjs", base));
  module = await createInstaller({ print: note, printErr: note });
  await check("lw_init");
}

async function send(file, sent, total) {
  const url = new URL(`release/${file.file}`, base);
  url.searchParams.set("v", manifest.digest ?? manifest.tag);
  const response = await fetch(url);
  if (!response.ok) throw new Error(`Could not download ${file.file} (HTTP ${response.status}).`);
  const path = `/${file.file.split("/").pop()}`;
  module.FS.writeFile(path, new Uint8Array(await response.arrayBuffer()));
  const timer = setInterval(() => {
    const max = module._lw_progress_max();
    const part = max > 0 ? Math.min(1, module._lw_progress_cnt() / max) : 0;
    progress.value = (sent + part * file.size) / total;
  }, 100);
  try {
    // Sending again replaces the variable, so a failed send can be repeated.
    await withRetry(`Sending ${file.name}`, () => {
      progress.value = sent / total;
      return check("lw_send", ["string", "number"], [path, file.archived ? 1 : 0]);
    });
  } finally {
    clearInterval(timer);
    module.FS.unlink(path);
  }
}

async function install() {
  const device = await navigator.usb
    .requestDevice({ filters: [{ vendorId: TI_VENDOR, productId: TI_CE_PRODUCT }] })
    .catch((e) => {
      if (e?.name === "NotFoundError") return null;
      throw e;
    });
  if (!device) return say("No calculator was chosen.");

  log.textContent = "";
  progress.value = 0;
  progress.hidden = false;
  await loadModule();

  say("Connecting to the calculator…");
  try {
    let info = await withRetry("Connecting to the calculator", async () =>
      JSON.parse((await call("lw_info_json", "string")) ?? "{}"));
    note(`Connected: ${info.model ?? "TI-84 Plus CE"}, OS ${info.os || "unknown"}.`);

    say("Checking the installed lwIP-CE version…");
    await isReady();
    const installed = await installedVersion();
    if (installed.installed && !installed.version) {
      throw new Error("Could not read the installed lwIP-CE version; no changes were made.");
    }
    if (installed.installed && installed.version && compareVersions(manifest.tag, installed.version) <= 0) {
      const message = "installed lwip-ce up to date, aborting";
      say(message, "ok");
      note(message);
      return;
    }

    if (installed.installed) {
      note(`Installed lwIP-CE ${installed.version}; release ${manifest.tag} is newer.`);
      say("Deleting the older lwIP-CE Application…");
      await isReady();
      // A retry first checks the listing: if the reply to an earlier delete
      // was lost after the app was removed, there is nothing left to delete.
      let deleteTried = false;
      await withRetry("Deleting the old lwIP-CE Application", async () => {
        if (deleteTried) {
          const present = await call("lw_installed_app_present");
          if (present < 0) throw linkError(-present, "", `Listing failed with error ${-present}.`);
          if (present === 0) return;
        }
        deleteTried = true;
        await check("lw_delete_installed_app");
      });
      note("Deleted the old lwIP-CE Application.");

      say("Garbage collecting calculator flash…");
      await isReady();
      await garbageCollect();
      say("Waiting for garbage collection to finish…");
      await isReady("Waiting for garbage collection to finish");
      note("Garbage collection completed.");
      info = await withRetry("Reading the calculator's free space", async () =>
        JSON.parse((await call("lw_info_json", "string")) ?? "{}"));
    } else {
      note("No lwIP-CE Application is installed.");
    }

    const archive = manifest.files.filter((f) => f.archived).reduce((n, f) => n + f.size, 0);
    if (info.flash_free != null && info.flash_free < archive) {
      note(`Archive has ${kib(info.flash_free)} free and the files need about ${kib(archive)}. ` +
        "Files already on the calculator are replaced, so this may still fit.");
    }

    const total = manifest.files.reduce((n, f) => n + f.size, 0);
    let sent = 0;
    for (const [i, file] of manifest.files.entries()) {
      say(`Sending ${file.name} (${i + 1} of ${manifest.files.length})…`);
      note(`Sending ${file.file.split("/").pop()} as ${file.name} to ${file.archived ? "Archive" : "RAM"}.`);
      await isReady();
      await send(file, sent, total);
      sent += file.size;
      progress.value = sent / total;
    }
    await isReady("Checking the calculator after sending");

    const run = manifest.run;
    if (info.os && osAtLeast(info.os, ASM_BLOCKED_FROM)) {
      say(`Files sent. OS ${info.os} blocks assembly programs, so start prgm${run.name} yourself ` +
        "after jailbreaking it with arTIfiCE.", "ok");
      return;
    }
    say(`Starting prgm${run.name}…`);
    // Not retried: if the reply was lost the program may already be running,
    // and starting it again would run the installer twice.
    try {
      await check("lw_execute", ["string", "number"], [run.name, run.type]);
    } catch (e) {
      throw e instanceof LinkError ? new LinkError(`Starting prgm${run.name} failed: ${e.message}`, e.code) : e;
    }
    say(`prgm${run.name} is running on the calculator. Follow its prompts there.`, "ok");
    note(`Started prgm${run.name}; waiting for the calculator to answer again.`);
    // The installer finishes in well under 30 s once its prompts are answered.
    await isReady(`Waiting for prgm${run.name} to finish`,
      { attempts: FINAL_READY_ATTEMPTS, delay: FINAL_READY_DELAY_MS });

    say("Checking the installed lwIP-CE version…");
    const result = await installedVersion();
    if (!result.installed || !result.version || compareVersions(manifest.tag, result.version) !== 0) {
      throw new Error(`prgm${run.name} finished, but the calculator reports ` +
        (result.installed ? `lwIP-CE ${result.version ?? "with an unreadable version"}`
          : "no lwIP-CE Application") + ` instead of ${manifest.tag}.`);
    }
    say(`lwIP-CE ${manifest.tag} is installed.`, "ok");
    note(`Installation complete: lwIP-CE ${result.version} is installed.`);
  } finally {
    await closeLink();
  }
}

async function start() {
  if (!("usb" in navigator)) {
    say("This browser has no WebUSB. Use Chrome, Edge or Opera on desktop.", "error");
    return;
  }
  manifest = await fetch(new URL("release/manifest.json", base), { cache: "no-store" })
    .then((r) => (r.ok ? r.json() : null))
    .catch(() => null);
  if (!manifest) {
    say("No release is bundled with this copy of the documentation.", "error");
    return;
  }
  const total = manifest.files.reduce((n, f) => n + f.size, 0);
  const link = Object.assign(document.createElement("a"), { href: manifest.url, textContent: manifest.tag });
  summary.replaceChildren("Installs lwIP-CE ", link, ` (${manifest.files.length} files, ${kib(total)}).`);

  if (!(await isolate())) {
    say("This browser could not enable the isolation the installer needs. Reload the page to try again.", "error");
    return;
  }
  sessionStorage.removeItem("lwip-coi-reload");
  button.disabled = false;
}

button.addEventListener("click", async () => {
  if (busy) return;
  busy = true;
  button.disabled = true;
  try {
    await install();
  } catch (e) {
    say(e?.message ?? String(e), "error");
    note(status.textContent);
    details.open = true;
  } finally {
    busy = false;
    button.disabled = false;
  }
});

start().catch((e) => say(e?.message ?? String(e), "error"));
