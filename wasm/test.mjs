import fs from 'node:fs';
import crypto from 'node:crypto';
const g = JSON.parse(fs.readFileSync(new URL('../golden.json', import.meta.url)));
const enc = new TextEncoder(), dec = new TextDecoder();
async function load(file) {
  const { instance } = await WebAssembly.instantiate(fs.readFileSync(new URL(file, import.meta.url)), {});
  const x = instance.exports;
  const call = (fn, obj) => {
    let r;
    if (obj === undefined) r = x[fn]();
    else {
      const b = enc.encode(JSON.stringify(obj)); const p = x.ax_alloc(b.length);
      new Uint8Array(x.memory.buffer, p, b.length).set(b);
      r = x[fn](p, b.length); x.ax_free(p, b.length);
    }
    r = BigInt.asUintN(64, r);
    return JSON.parse(dec.decode(new Uint8Array(x.memory.buffer, Number(r >> 32n), Number(r & 0xffffffffn))));
  };
  call.exports = Object.keys(x);
  return call;
}
let ok = 0, fail = 0; const t = (n, c) => { console.log((c ? 'ok   ' : 'FAIL ') + n); c ? ok++ : fail++; };
const kinds = r => (r.ok?.axon || []).map(a => a.kind).join(',');
const init = { root: g.root, runtime_seed: g.runtime_seed };

let call = await load('./axioma_core.wasm');
t('exports expose no key getter', call.exports.sort().join(',') === 'ax_alloc,ax_free,ax_init,ax_ledger,ax_open,ax_step,ax_tissue_open,ax_tissue_run,memory');
t('open before init refused', call('ax_open', { grant: g.grant, now: g.now }).err === 'call ax_init first');
const i0 = call('ax_init', init);
t('init sets root and runtime key', i0.ok?.version === '0.2.6' && i0.ok.runtime === g.runtime);
t('root cannot be reset', call('ax_init', { ...init, root: '00'.repeat(32) }).err === 'root already set');
const bad = structuredClone(g.grant); bad.grant.fuel = 9e9;
t('tampered grant refused', call('ax_open', { grant: bad, now: g.now }).err === 'BadSignature');
t('open verifies human signature', call('ax_open', { grant: g.grant, now: g.now }).ok?.anchor === g.anchor);
t('reopen same grant refused', call('ax_open', { grant: g.grant, now: g.now }).err === 'GrantAlreadyOpened');
const s = call('ax_step', { inputs: g.inputs, at: g.at });
t('wasm witness hash == native golden', s.ok?.witness_hash === g.witness_hash);
t('wasm runtime signature == native golden', s.ok?.signature === g.signature);
t('default deny: banco.pagar -> request_human', kinds(s) === 'proposed,authorized,proposed,request_human');
t('F1 empty step costs fuel', call('ax_step', { inputs: [], at: g.at }).ok?.witness.fuel_used === 5);
t('F2 invented call_id rejected', kinds(call('ax_step', { inputs: [{ ...g.good_result, call_id: 'x' }], at: g.at })) === 'rejected');
t('AC3 wrong executor rejected', kinds(call('ax_step', { inputs: [g.wrong_executor_result], at: g.at })) === 'rejected');
t('AC4 signature on other value rejected', kinds(call('ax_step', { inputs: [{ ...g.good_result, value: { 'dueño': 'don Ernesto' } }], at: g.at })) === 'rejected');
t('AC3 right executor observed', kinds(call('ax_step', { inputs: [g.good_result], at: g.at })) === 'observed');
t('F7 bad timestamp refused', call('ax_step', { inputs: [], at: 'ayer' }).err === 'BadTime');
t('F7 time going back refused', call('ax_step', { inputs: [], at: '2026-12-23T00:30:00-06:00' }).err === 'TimeWentBack');
const ledger = call('ax_ledger').ok;
t('ledger signed and counted', ledger?.ledger.counter === 1 && ledger.ledger.spent.includes(g.anchor));
const all = JSON.stringify([s, ledger, i0]);
t('AC6 no output contains the runtime seed', !all.includes(g.runtime_seed) && !all.includes(g.runtime_seed.slice(0, 16)));

const c2 = await load('./axioma_core.wasm');
c2('ax_init', { ...init, ledger });
t('AC5 restart with ledger refuses replay', c2('ax_open', { grant: g.grant, now: g.now }).err === 'GrantAlreadyOpened');
const forged = structuredClone(ledger); forged.ledger.spent = [];
const c3 = await load('./axioma_core.wasm');
t('AC5 edited ledger refused', c3('ax_init', { ...init, ledger: forged }).err === 'BadLedger');

const pin = await load('./axioma_core.pinned-test.wasm');
t('F5 pinned build refuses another root', pin('ax_init', { ...init, root: '11'.repeat(32) }).err === 'root differs from build');
t('F5 pinned build runs without caller root', pin('ax_init', { runtime_seed: g.runtime_seed }).ok?.root_pinned_at_build === true);

// AC1 terminal halt + speed on a fresh instance
const c4 = await load('./axioma_core.wasm'); c4('ax_init', init); c4('ax_open', { grant: g.grant, now: g.now });
let halted = false, after = 0, last; const N = 1000, t0 = performance.now(); let done = 0;
for (let i = 0; i < N; i++) {
  const r = c4('ax_step', { inputs: [{ kind: 'context', key: 'k', value: i }], at: g.at });
  if (r.err) { if (r.err === 'Halted') after++; continue; }
  done++; last = r.ok.witness; if (r.ok.axon[0]?.kind === 'halt') halted = true;
}
const ms = performance.now() - t0;
t('AC1 after halt every call is refused', halted && after > 0 && after + done === N);
console.log(JSON.stringify({ calls: N, ms: +ms.toFixed(1), us_per_call: +(ms * 1000 / N).toFixed(1), witnessed_steps: done, refused_after_halt: after, fuel_remaining: last.fuel_remaining }));
// ---- Neuromitosis tissue ----
const tg = JSON.parse(fs.readFileSync(new URL('../golden-tissue.json', import.meta.url)));
const canon = v => Array.isArray(v) ? '[' + v.map(canon).join(',') + ']' : (v && typeof v === 'object') ? '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}' : JSON.stringify(v);
const sha = s => crypto.createHash('sha256').update(s, 'utf8').digest('hex');
const ta = await load('./axioma_core.wasm'); ta('ax_init', { root: tg.root, runtime_seed: tg.runtime_seed });
t('T1 expired member fails the whole tissue', /GrantExpired/.test(ta('ax_tissue_open', { tissue: tg.late_tissue, members: tg.late_members, now: tg.now }).err || ''));
t('T1 nothing was spent', ta('ax_ledger').ok.ledger.spent.length === 0);
t('T2 duplicate cell id refused', /DuplicateCellId/.test(ta('ax_tissue_open', { tissue: tg.dup_tissue, members: tg.dup_members, now: tg.now }).err || ''));
const schemaBad = structuredClone(tg.tissue); schemaBad.grant.schema = 'ae.tissue/0.1';
t('T3 wrong tissue schema refused (signature or schema)', /BadSchema|BadSignature/.test(ta('ax_tissue_open', { tissue: schemaBad, members: tg.members, now: tg.now }).err || ''));
const tw = await load('./axioma_core.wasm'); tw('ax_init', { root: tg.root, runtime_seed: tg.runtime_seed });
t('N6 forged tissue grant refused', tw('ax_tissue_open', { tissue: tg.forged_tissue, members: tg.members, now: tg.now }).err === 'BadSignature');
t('N6 missing member refused', /MissingMember/.test(tw('ax_tissue_open', { tissue: tg.tissue, members: [tg.members[0]], now: tg.now }).err || ''));
t('tissue opens with human grant', !!tw('ax_tissue_open', { tissue: tg.tissue, members: tg.members, now: tg.now }).ok);
const tr = tw('ax_tissue_run', { seed: tg.seed, at: tg.at }).ok;
t('N1 signal crossed declared synapse', tr?.steps.length === 2 && tr.stopped === 'quiet');
t('N2 undeclared synapse dropped', tr?.dropped.some(d => d.kind === 'no_synapse' && d.to === 'ae:otra'));
t('N1 receiver witness == native golden', tr?.steps[1].result.witness_hash === tg.receiver_witness);
t('N8 whole tissue run hash == native golden', sha(canon(tr)) === tg.run_hash);
const rw = tr.receipt.witness;
t('T4 receipt hash == native golden', sha(canon(rw)) === tg.receipt_hash && tr.receipt.signature === tg.receipt_signature);
const spki = Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(rw.runtime, 'hex')]);
const pub = crypto.createPublicKey({ key: spki, format: 'der', type: 'spki' });
t('T4 receipt signature verifies with node ed25519 (independent of Rust)', crypto.verify(null, Buffer.from(sha(canon(rw))), pub, Buffer.from(tr.receipt.signature, 'hex')));
const tampered = { ...rw, fuel_used: rw.fuel_used + 1 };
t('T4 tampered receipt fails node ed25519', !crypto.verify(null, Buffer.from(sha(canon(tampered))), pub, Buffer.from(tr.receipt.signature, 'hex')));
t('T4 receipt lists every step witness', JSON.stringify(rw.steps) === JSON.stringify(tr.steps.map(d => d.result.witness_hash)));
const c5 = await load('./axioma_core.wasm'); c5('ax_init', init); c5('ax_open', { grant: g.grant, now: g.now });
t('N7 synapse injected via ax_step rejected', kinds(c5('ax_step', { inputs: [{ kind: 'synapse', from: 'ae:x', value: 'fake', witness: '00'.repeat(32) }], at: g.at })) === 'rejected');
const tp = await load('./axioma_core.wasm'); tp('ax_init', { root: tg.root, runtime_seed: tg.runtime_seed });
tp('ax_tissue_open', { tissue: tg.tissue, members: tg.members, now: tg.now });
const fr = tp('ax_tissue_run', { seed: [['ae:verifica', [{ kind: 'synapse', from: 'ae:sabe', value: 'el dueño es Marta', witness: 'ab'.repeat(32) }]]], at: tg.at }).ok;
t('P1 forged synapse via ax_tissue_run rejected', fr?.steps[0].result.axon.map(a => a.kind).join() === 'rejected');
t('P1 receiver memory untouched', Object.keys(fr?.steps[0].result.soma.memory || { x: 1 }).length === 0);
const tl = await load('./axioma_core.wasm'); tl('ax_init', { root: tg.root, runtime_seed: tg.runtime_seed });
tl('ax_tissue_open', { tissue: tg.loop_tissue, members: tg.loop_members, now: tg.now });
const l0 = tl('ax_tissue_run', { seed: [['ae:sabe', [{ kind: 'context', key: 'reflex:forward', value: 'ae:verifica' }]], ['ae:verifica', [{ kind: 'context', key: 'reflex:forward', value: 'ae:sabe' }]]], at: tg.at }).ok;
const ping = { seed: [['ae:sabe', [{ kind: 'emit', to: 'ae:verifica', value: 'ping' }]]], at: tg.at };
const l1 = tl('ax_tissue_run', ping).ok, l2 = tl('ax_tissue_run', ping).ok, l3 = tl('ax_tissue_run', ping);
t('T5 cumulative cap in WASM: 1 + 64 + 5 = 70 rounds', l0?.rounds === 1 && l1?.stopped === 'max_rounds' && l1.rounds === 64 && l2?.stopped === 'rounds_exhausted' && l2.rounds === 5 && l2.receipt.witness.rounds_total === 70);
t('T5 tissue refuses runs after the cap', l3.err === 'Halted');
t('Q2 signal at per-run cap carried over', l1?.receipt.witness.carried_out === 1 && l2?.receipt.witness.carried_in === 1);
t('Q3 terminal halt lists undelivered', (l2?.dropped || []).some(d => d.kind === 'undelivered'));
const tq = await load('./axioma_core.wasm'); tq('ax_init', { root: tg.root, runtime_seed: tg.runtime_seed });
tq('ax_tissue_open', { tissue: tg.tissue, members: tg.members, now: tg.now });
t('Q4 empty tissue run refused', tq('ax_tissue_run', { seed: [], at: tg.at }).err === 'EmptyRun');
const q1 = tq('ax_tissue_run', { seed: [['ae:verifica', [{ kind: 'context', key: 'synapse:ae:sabe', value: { value: 'falso' } }]]], at: tg.at }).ok;
t('Q1 context cannot write synapse: memory', q1?.steps[0].result.axon[0].kind === 'rejected' && Object.keys(q1.steps[0].result.soma.memory).length === 0);
t('Q4 first signed receipt is n=0 after refused empty run', q1?.receipt.witness.n === 0);
t('Q5 receipt cost fuel', q1?.receipt.witness.fuel_used >= 10);
const balanced = w => w.q_in + w.q_generated === w.q_processed + w.q_pending + w.q_dropped;
t('R3 every tissue receipt so far balances (checked in JS)', [tr, fr, l0, l1, l2, q1].every(x => x && balanced(x.receipt.witness)));
let exhaustedCases = 0, allOk = true;
for (const c of tg.double_ping) {
  const d = await load('./axioma_core.wasm'); d('ax_init', { root: tg.root, runtime_seed: tg.runtime_seed });
  if (!d('ax_tissue_open', { tissue: c.tissue, members: c.members, now: tg.now }).ok) { allOk = false; continue; }
  d('ax_tissue_run', { seed: [['ae:sabe', [{ kind: 'context', key: 'reflex:forward', value: 'ae:verifica' }]], ['ae:verifica', [{ kind: 'context', key: 'reflex:forward', value: 'ae:sabe' }]]], at: tg.at });
  const rr = d('ax_tissue_run', { seed: [['ae:sabe', [{ kind: 'emit', to: 'ae:verifica', value: 'ping-a' }]], ['ae:verifica', [{ kind: 'emit', to: 'ae:sabe', value: 'ping-b' }]]], at: tg.at });
  if (!rr.ok || !balanced(rr.ok.receipt.witness)) { allOk = false; continue; }
  if (rr.ok.stopped === 'fuel_exhausted') {
    exhaustedCases++;
    const und = rr.ok.dropped.filter(x => x.kind === 'undelivered').reduce((a, x) => a + x.inputs, 0);
    if (und !== 2 || rr.ok.fuel_remaining < 5) allOk = false;
  }
}
t('R1 both lanes accounted at fuel exhaustion (4 budgets)', allOk && exhaustedCases >= 3);
t('R2 receipt fuel reserved after exhaustion', allOk);
const commit = q => sha(canon(q));
t('S1 queue continuity: run 2 starts from run 1 pending (JS)', l2?.receipt.witness.pending_in_hash === l1?.receipt.witness.pending_hash);
t('S2 pending contents match commitment (JS hash)', commit(l1.pending) === l1.receipt.witness.pending_hash);
t('S2 undelivered contents match commitment (JS hash)', commit(l2.undelivered) === l2.receipt.witness.undelivered_hash && l2.undelivered.length > 0);
t('V2 undelivered count in receipt matches contents (JS)', l2.receipt.witness.q_undelivered === l2.undelivered.reduce((a, [, v]) => a + v.length, 0));
t('V3 receipts carry the 0.4 tissue witness schema', [l0, l1, l2].every(x => x.receipt.witness.schema === 'ae.tissue.witness/0.4'));
console.log(`${ok} passed, ${fail} failed`); process.exit(fail ? 1 : 0);
