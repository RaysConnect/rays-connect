// Read-only device profiling. CPU 100% means one fully occupied core.
// ADB must select one device (or use ANDROID_SERIAL). No root or app debug flag needed.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import fs from 'node:fs';
const run = promisify(execFile);
const adb = process.env.ADB || 'adb';
const seconds = Number(process.argv[2] || 120);
const output = process.argv[3] || 'android-resources.json';
const packageName = 'com.rays.connect';
if (!Number.isFinite(seconds) || seconds < 10) throw Error('Duration must be at least 10 seconds');
const shell = async (...args) => (await run(adb, ['shell', ...args], { windowsHide: true, maxBuffer: 2 * 1024 * 1024, timeout: 15000 })).stdout;
const namedPids = async name => {
    try { return (await shell('pidof', name)).trim().split(/\s+/).filter(pid => /^\d+$/.test(pid)).map(Number); }
    catch (error) { if (error.code === 1) return []; throw error; }
};
const appPids = [...await namedPids(packageName), ...await namedPids(`${packageName}:connection`)];
if (!appPids.length) throw Error('No running Rays UI or connection process found');
const services = await shell('dumpsys', 'activity', 'services', packageName);
const renderers = [...services.matchAll(/app=ProcessRecord\{\S+\s+(\d+):[^\r\n]*sandboxed_process[^\r\n]*/g)].map(m => Number(m[1]));
const pids = [...new Set([...appPids, ...renderers])];
const hz = Number((await shell('getconf', 'CLK_TCK')).trim());
const pageBytes = Number((await shell('getconf', 'PAGESIZE')).trim());
if (!(hz > 0) || !(pageBytes > 0)) throw Error('Invalid device clock or page size');
const prior = new Map(), start = performance.now();
const report = { packageName, pids, cpuScale: '100 percent per CPU core', pageBytes, clockTicksPerSecond: hz, started: new Date().toISOString(), samples: [], limitations: 'USB charging prevents battery-life estimation. Memory PSS includes shared-page attribution and is not allocated heap size. Renderer discovery uses the device activity-service records; inspect pids to confirm coverage.' };
while (performance.now() - start < seconds * 1000) {
    const began = performance.now(), processes = [];
    for (const pid of pids) {
        const raw = await shell('cat', `/proc/${pid}/stat`);
        const stat = raw.slice(raw.lastIndexOf(') ') + 2).trim().split(/\s+/);
        const ticks = Number(stat[11]) + Number(stat[12]), at = performance.now();
        const previous = prior.get(pid);
        const mem = await shell('dumpsys', 'meminfo', '-s', String(pid));
        const pss = mem.match(/TOTAL PSS:\s*(\d+)/);
        if (!pss || !Number.isFinite(ticks)) throw Error(`Invalid process metrics for ${pid}`);
        processes.push({ pid, cpuOneCorePercent: previous ? 100 * (ticks - previous.ticks) / hz / ((at - previous.at) / 1000) : null, threads: Number(stat[17]), rssKiB: Number(stat[21]) * pageBytes / 1024, pssKiB: Number(pss[1]), nativeHeapPssKiB: Number(mem.match(/Native Heap:\s*(\d+)/)?.[1] || 0), graphicsPssKiB: Number(mem.match(/Graphics:\s*(\d+)/)?.[1] || 0) });
        prior.set(pid, { ticks, at });
    }
    const battery = await shell('dumpsys', 'battery');
    const sample = { elapsedSeconds: (performance.now() - start) / 1000, processes, totalPssMiB: processes.reduce((sum, p) => sum + p.pssKiB, 0) / 1024, totalCpuOneCorePercent: processes.every(p => p.cpuOneCorePercent !== null) ? processes.reduce((sum, p) => sum + p.cpuOneCorePercent, 0) : null, batteryTempC: Number(battery.match(/temperature:\s*(\d+)/)?.[1]) / 10, usbPowered: /USB powered: true/.test(battery) };
    report.samples.push(sample);
    fs.writeFileSync(output, JSON.stringify(report, null, 2));
    console.log(JSON.stringify(sample));
    const delay = Math.min(seconds * 1000 - (performance.now() - start), Math.max(0, 5000 - (performance.now() - began)));
    if (delay > 0) await new Promise(resolve => setTimeout(resolve, delay));
}
const cpu = report.samples.map(s => s.totalCpuOneCorePercent).filter(v => v !== null);
if (cpu.length === 0) throw Error('No CPU interval completed; increase the duration');
report.finished = new Date().toISOString();
report.summary = { samples: report.samples.length, meanCpuOneCorePercent: cpu.reduce((a, b) => a + b, 0) / cpu.length, maxCpuOneCorePercent: Math.max(...cpu), minPssMiB: Math.min(...report.samples.map(s => s.totalPssMiB)), maxPssMiB: Math.max(...report.samples.map(s => s.totalPssMiB)), maxBatteryTempC: Math.max(...report.samples.map(s => s.batteryTempC)) };
fs.writeFileSync(output, JSON.stringify(report, null, 2));
console.log(JSON.stringify(report.summary));
