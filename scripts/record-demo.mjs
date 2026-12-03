// Usage: CHROME=/path/to/chrome FFMPEG=/path/to/ffmpeg node scripts/record-demo.mjs
// Regenerate docs/demo/report.html with "machunt demo" before recording.
import { spawn, execFileSync } from 'node:child_process';
import { mkdtempSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { once } from 'node:events';

const output = fileURLToPath(new URL('../docs/demo/', import.meta.url));
const report = join(output, 'report.html');
if (!readFileSync(report, 'utf8').includes('This example uses fictional software')) {
  throw new Error('Recording requires the public synthetic report.');
}
const shots = [
  [6, 'window.scrollTo(0, 0)', 'Open the sample report to see an example based on two fictional scans.'],
  [8, 'focusOn(".card")', 'Photo Shelf Helper kept its startup entry. The program it opens changed.'],
  [8, 'document.querySelector(".before-choice").click(); focusOn(".compare")', 'Select Previous scan. Photo Shelf started the helper under the DEMO-SHELF signing team.'],
  [8, 'document.querySelector(".after-choice").click(); focusOn(".compare")', 'Select Current scan. It now starts Photo Import, signed by a different team.'],
  [10, 'document.querySelector(".evidence").open = true; focusOn(".evidence")', 'Open the evidence to inspect the installer receipt, source path, and signing details.'],
  [9, 'focusOn(".verify")', 'How to check gives you a place to look: Login Items & Extensions in System Settings.'],
  [11, 'document.querySelector(".module:last-child").open = true; focusOn("#coverage")', 'Scan coverage tells you which sources were available. This example could not read privacy permissions.'],
];
const scratch = mkdtempSync(join(tmpdir(), 'machunt-record-'));
const profile = join(scratch, 'profile');
mkdirSync(profile);
const chrome = spawn(process.env.CHROME || '/Applications/Google Chrome.app/Contents/MacOS/Google Chrome', [
  '--headless', '--no-first-run', '--no-default-browser-check', '--disable-background-networking',
  '--disable-component-update', '--hide-scrollbars', '--remote-debugging-pipe', '--user-data-dir=' + profile
], { stdio: ['ignore', 'ignore', 'inherit', 'pipe', 'pipe'] });

let counter = 0, received = '';
const pending = new Map();
chrome.stdio[4].setEncoding('utf8');
chrome.stdio[4].on('data', chunk => {
  received += chunk;
  let end;
  while ((end = received.indexOf('\0')) !== -1) {
    const packet = JSON.parse(received.slice(0, end));
    received = received.slice(end + 1);
    const job = pending.get(packet.id);
    if (!job) continue;
    pending.delete(packet.id);
    clearTimeout(job.timer);
    if (packet.error) job.reject(new Error(packet.error.message));
    else job.resolve(packet.result);
  }
});
function call(method, params = {}, sessionId) {
  return new Promise((resolve, reject) => {
    const id = ++counter;
    const timer = setTimeout(() => { pending.delete(id); reject(new Error('Timed out: ' + method)); }, 12000);
    pending.set(id, { resolve, reject, timer });
    chrome.stdio[3].write(JSON.stringify({ method, params, id, sessionId }) + '\0');
  });
}
const delay = ms => new Promise(resolve => setTimeout(resolve, ms));
const stamp = secs => '00:' + String(Math.floor(secs / 60)).padStart(2, '0') + ':' + String(secs % 60).padStart(2, '0') + '.000';

try {
  const { targetId } = await call('Target.createTarget', { url: 'about:blank' });
  const { sessionId } = await call('Target.attachToTarget', { targetId, flatten: true });
  const page = (method, params) => call(method, params, sessionId);
  const evaluate = async expression => {
    const result = await page('Runtime.evaluate', { expression, returnByValue: true });
    if (result.exceptionDetails) throw new Error(result.exceptionDetails.exception?.description || expression);
    return result.result.value;
  };
  const size = (width, height) => page('Emulation.setDeviceMetricsOverride', { width, height, deviceScaleFactor: 1, mobile: false });
  async function screenshot(path, format) {
    const result = await page('Page.captureScreenshot', { format, fromSurface: true, ...(format === 'jpeg' ? { quality: 91 } : {}) });
    writeFileSync(path, Buffer.from(result.data, 'base64'));
  }
  await size(1100, 720);
  await page('Page.navigate', { url: pathToFileURL(report).href });
  for (let count = 0; count < 30 && !(await evaluate('document.querySelector(".card") !== null')); count++) await delay(100);
  await evaluate('if (!document.querySelector(".panel.before") || !document.querySelector(".panel.after")) throw Error("Missing sample comparison")');
  await screenshot(join(output, 'report-preview.png'), 'png');
  await size(1280, 720);
  await evaluate('window.focusOn = selector => { const box = document.querySelector(selector).getBoundingClientRect(); window.scrollTo(0, box.top + window.scrollY - 82) }');
  const frames = [], cues = [];
  let elapsed = 0, frameNumber = 0;
  async function frame(seconds) {
    const name = String(frameNumber++).padStart(3, '0') + '.jpg';
    await screenshot(join(scratch, name), 'jpeg');
    frames.push("file '" + name + "'", 'duration ' + seconds);
  }
  for (const [duration, action, caption] of shots) {
    const before = await evaluate('scrollY');
    await evaluate(action);
    const after = await evaluate('scrollY');
    const pan = Math.abs(after - before) > 4;
    if (pan) for (let step = 1; step <= 8; step++) {
      await evaluate('window.scrollTo(0,' + Math.round(before + (after - before) * step / 8) + ')');
      await frame(0.08);
    }
    await frame(duration - (pan ? 0.64 : 0));
    cues.push(stamp(elapsed) + ' --> ' + stamp(elapsed + duration) + '\n' + caption);
    elapsed += duration;
  }
  frames.push(frames.at(-2));
  writeFileSync(join(scratch, 'shots.txt'), frames.join('\n') + '\n');
  writeFileSync(join(scratch, 'walkthrough.vtt'), 'WEBVTT\n\n' + cues.join('\n\n') + '\n');
  execFileSync(process.env.FFMPEG || 'ffmpeg', ['-y', '-loglevel', 'error', '-f', 'concat', '-safe', '0',
    '-i', join(scratch, 'shots.txt'), '-i', join(scratch, 'walkthrough.vtt'), '-t', String(elapsed), '-vf', 'fps=25',
    '-c:v', 'libx264', '-crf', '22', '-pix_fmt', 'yuv420p', '-c:s', 'mov_text', '-metadata:s:s:0', 'language=eng',
    '-disposition:s:0', 'default', '-movflags', '+faststart', join(scratch, 'walkthrough.mp4')], { stdio: 'inherit' });
  for (const name of ['walkthrough.mp4', 'walkthrough.vtt']) renameSync(join(scratch, name), join(output, name));
} finally {
  const closed = once(chrome, 'exit').catch(() => {});
  chrome.kill('SIGTERM');
  await Promise.race([closed, delay(1500)]);
  rmSync(scratch, { recursive: true, force: true, maxRetries: 3, retryDelay: 150 });
}
