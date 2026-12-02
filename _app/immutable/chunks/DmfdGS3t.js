import{K as e,Q as t,Y as n,Z as r,et as i,ht as a,j as o,k as s,l as c,lt as l,m as u,mt as d,q as ee,ut as te}from"./qzjbwbTS.js";import{t as f}from"./hWJyV7ZK.js";import{t as p}from"./Bk6YI9cY.js";import{t as m}from"./Bxb5ARkv.js";import{n as h}from"./D7P638yv.js";import{t as g}from"./CBF1pNwD.js";import"./CMLJYHjj.js";var ne=o(`<p>How Zap pins the evaluator that runs the config and the content it fetches,
what <code>zap.lock</code> <code>~/.zap</code>. Background: <a>concepts.md</a>.</p><p><code>zap.lock</code> is <strong>declared intent</strong>, not cached state. It belongs in version
control with the config. It records the toolchain pin and the tracked pins;
everything else Zap knows about a machine it reads live. The file is the
config's name with <code>.lock</code> for its extension, a regular file: a config itself named <code>*.lock</code> is refused
(the lock would overwrite it), and so is a symlink where the lock goes, by every
read and every write.</p><h2>The toolchain pin</h2><p>Every command but <code>zap lock</code> evaluates the config only with the gro
whose blake3 the lock's <code>toolchain</code> records:</p><!><p><code>zap lock</code> writes it: it hashes the gro that <code>--gro</code> or <code>ZAP_GRO</code> names,
evaluates the config with it, and records its blake3, whatever the
lock pinned before. It prints the pin, and the one it replaced when the pin
moved:</p><!><p>A moved pin reads <code>pinned gro &lt;new> (was &lt;old>)</code>. Every other command reads the
pin before it evaluates:</p><ul><li><strong>no pin</strong>, because there is no lock or no <code>zap lock</code> has pinned one in it,
refuses the evaluation, exit 2, saying to run <code>zap lock</code>;</li><li><strong>a gro that hashes to something else</strong> refuses, exit 2: run <code>zap lock</code> to
pin the one you mean to use, or point <code>--gro</code> <code>zap update</code> doesn't re-pin it: moving the evaluator is <code>zap lock</code>'s alone, so
it shows up in the lock's diff by itself;</li><li><code>zap lock --check</code> reports a gro off its pin as a stale toolchain pin, exit
1, and evaluates nothing, so the entries go unchecked until it is pinned.</li></ul><p>A build of gro is not reproducible across machines, so the pin names one
build: another machine evaluates the config only with a copy of the same
bytes, or after its own <code>zap lock</code>, which shows in the lock's diff. An
unchanged gro isn't hashed in full on every command
(<a>On-disk state</a>).</p><p>A <code>"version": 1</code> lock has no toolchain pin: it reads, and every command refuses
until <code>zap lock</code> rewrites it. A <code>"version": 2</code> or <code>3</code> lock that pins a toolchain
names its pin <code>fgro_blake3</code>, which this <code>zap</code> doesn't read: every command but
a plain <code>zap lock</code> refuses it (<code>zap lock --check</code> included), exit 2, with a hint to run <code>zap lock</code>, which rebuilds it
as version 4. <code>zap lock</code> re-resolves every entry as it rebuilds, so an entry
whose upstream moved gets a new pin: check the lock's diff. A
lock with a <code>version</code> newer than this <code>zap</code> reads is refused, <code>zap lock</code> </p><h2>Two kinds of fetched content</h2><p>A <code>file</code> with <code>remote</code> content, a <code>build</code>, whose source archive is fetched and
built, and an <code>apt_repo</code>, whose signing key is fetched and installed, take bytes
from a URL. Each is pinned by the <strong>blake3 of the
fetched bytes</strong>, so the same declaration always resolves to the same bytes. The
pin lives in one of two places:</p><table><thead><tr><th></th><th>Where the pin lives</th><th>Lock entry</th><th>How it moves</th></tr></thead><tbody><tr><td><strong>Vendored</strong></td><td>in the config: <code>blake3: '…'</code> on the <code>remote</code> content or the <code>source</code>, <code>key_blake3: '…'</code> on an <code>apt_repo</code></td><td>none</td><td>edit the hash in <code>zap.ts</code></td></tr><tr><td><strong>Tracked</strong></td><td>in <code>zap.lock</code>, next to <code>zap.ts</code></td><td>one per resource</td><td><code>zap update &lt;id></code> or <code>zap lock</code></td></tr></tbody></table><p>Vendored is self-contained: a URL and a hash, both in the config, and editing
the version means editing the hash. Tracked is the reviewed-upgrade path: bump
the version in the config, run <code>zap update</code>, and read the new pin in the lock
diff before committing both.</p><h2>What an entry holds</h2><!><p><code>kind</code> is <code>remote_file</code>, <code>build</code>, or <code>apt_key</code>. <code>blake3</code> is the pin, 64 lowercase hex with no prefix. <code>config_hash</code>, in the
same form, is the blake3 of the resource's declaration with the pin folded in
and Zap's resource-hash version ahead of it: the fixed point the entry was
minted for. It is how Zap knows an entry is <strong>stale</strong>: edit what the hash covers
(the URL, a <code>strip_components</code>, a <code>build</code>'s <code>run</code>, an <code>apt_repo</code>'s <code>source</code>) and the recomputed hash no
longer matches, so the pin is no longer known to be the pin for <em>this</em> <code>id</code>, <code>name</code>, <code>depends_on</code>), an <code>auth</code> <code>file</code>'s <code>validate</code> command. A new Zap version that changes what the hash covers
reads every entry stale once, until <code>zap update</code>.</p><p>The hash is unkeyed. It tells a stale entry from a current one, not a genuine
entry from a forged one: whoever can edit <code>zap.lock</code> <code>config_hash</code> for any pin. The lock is trusted as reviewed input, like the
config beside it, so review its diff before committing it.</p><p><code>zap.lock</code> is committed, so the hash must not be a way to test a guess at a
secret. A reference that is a <a>secret</a> <code>auth</code> credential, by <code>mask()</code>, by its name, or by the form of its value) is
hashed as the fixed token <code>[MASKED:NAME]</code>, whatever its value. Consequences:</p><ul><li>Rotating a token in a tracked URL doesn't make the entry stale. The lock
verifies on a machine that doesn't have the secret when the entry's URL and
path hold no non-secret reference, and when the secret is one by more than the
form of its value (a variable secret only by that form has to be set).</li><li>A reference that only <em>looks</em> like a secret (<code>KEYCLOAK_VERSION</code>) loses its
staleness signal too. <code>zap lock</code>, <code>zap update</code>, and <code>zap lock --check</code> <code>note:</code> naming each reference addressed this way because of its name or the
form of its value, with the reason; <code>zap.unmask('NAME')</code> makes a non-secret
one count again.</li><li>Whether a reference is a secret can depend on its value: a URL is one only
while it holds a password, and a secret-named variable isn't one while it
holds a switch (<code>true</code>, <code>1</code>). An entry minted under one reading and checked
under the other never reads current: it reads stale, or unverifiable when the
variable is unset and only its value would make it a secret.</li></ul><p>Any other reference is hashed by its resolved value, with every secret value
the config references anywhere replaced by its token where it occurs inside it,
as the output masking replaces it: a <code>DOWNLOAD_URL</code> <code>SIGNING_SECRET</code> <code>[MASKED:SIGNING_SECRET]</code>, so its entry moves when the rest of the URL does and
not when the secret is rotated with it. A secret shorter than 8 characters, or any
form of it shorter than that (trimmed, or with its <code>\\n</code> decoded), is not replaced:
replacing <code>zig</code> wherever it occurs would move unrelated addresses with the
secret's value, and so few characters are guessable anyway. A secret can only
be replaced while it is set. While a variable the config uses as a secret (by its
use as a credential, <code>mask()</code>, or its name) is unset, <code>zap lock</code> and <code>zap update</code> <code>BASE_URL</code> with a token in it) that no secret reference
names should be listed in <code>mask()</code>. A <code>build</code>'s <code>run</code>, <code>env</code> values, and <code>verify</code> </p><h2>Standing</h2><p>Every command that reads the lock classifies each tracked resource:</p><table><thead><tr><th>Standing</th><th>Meaning</th></tr></thead><tbody><tr><td>current</td><td>the entry's <code>config_hash</code> matches the resource</td></tr><tr><td>missing</td><td>the resource is tracked but has no entry</td></tr><tr><td>stale</td><td>the resource changed since the entry was minted</td></tr><tr><td>unverifiable</td><td>a variable the hash depends on is unset: a non-secret reference, or a secret a non-secret value could hold</td></tr><tr><td>orphan</td><td>an entry for a resource the config no longer declares (warn only)</td></tr></tbody></table><p><code>zap lock --check</code> reports the standing as its gate and exits 1 for missing,
stale, or unverifiable. The read-only commands (<code>plan</code>, <code>detect</code>, <code>status</code>, the
deploy preflight) lead their output with a <code>LOCK</code> <code>apply</code> refuses a stale or unverifiable entry instead, as does a <code>deploy</code> <a>cli.md</a> has every command's exit
codes).</p><h2>Who writes, who reads</h2><p>Only <code>apply --wetrun</code> and the lock verbs write the file. Each keeps the
toolchain pin it found, except <code>zap lock</code> <code>zap version</code> validates the file, and refuses one that doesn't parse.</p><p>A write takes an exclusive <code>flock</code> on <code>zap.lock</code> itself, opened for writing, so
concurrent writers take turns. <code>apply --wetrun</code> and <code>zap update</code> <code>zap lock</code> rewrites the file whole, reading the old one only for the pin it
replaces and to refuse one newer than it reads, so it rebuilds one that no
longer parses, such as one left with merge-conflict markers. A <code>zap.lock</code> is
refused (<code>zap.lock is not writable</code> <code>zap.lock</code> that is empty reads as no lock.</p><ul><li><strong><code>zap apply</code></strong>: a dry run resolves any <em>missing</em> <code>resolved, not yet written to zap.lock</code> <strong>stale</strong> or <strong>unverifiable</strong> entry is an error on apply, never
auto-reconciled: the message says what to run.</li><li><strong>No pin is minted from a URL Zap can't fully resolve.</strong> If a tracked URL
references a variable that is unset or empty, <code>zap lock</code> <code>zap update</code> fails that entry, naming the variable; nothing is fetched with
the reference blank. A dry <code>zap apply</code> holds the resource instead (exit 1),
and a wetrun's env gate has already stopped the run.</li><li><strong><code>zap lock</code></strong>: rebuild. Pins the toolchain, re-fetches every tracked source,
re-mints every entry, drops orphans, rewrites the file. All or nothing. The
only verb that prunes, and the only one that moves the toolchain pin.</li><li><strong><code>zap lock --check</code></strong>: offline classification, no network, no detection,
after the toolchain pin is checked against gro.</li><li><strong><code>zap update [ids…]</code></strong>: re-fetch the named resources, or all tracked ones.
An entry is rewritten when its pin advanced <em>or</em> when its <code>config_hash</code> was
stale (same bytes, edited resource), so the <code>zap update &lt;id></code> the stale error
prescribes always clears it. Each advance is written as it happens; a failure
later in the run keeps the earlier advances.</li><li><strong><code>plan</code>, <code>detect</code>, <code>status</code>, deploy's preflight</strong>: read-only. They never
mint, and they <strong>withhold</strong> any pin that isn't current. The resource then
behaves exactly like one with no pin: <code>undetermined</code> <code>plan</code> report "converged" for a config <code>apply</code> refuses.</li></ul><h2>What detection compares</h2><p>The pin is the desired side of the comparison; detection never fetches. An
unextracted <code>remote</code> file is compared by digest against the pinned bytes; an
extracted one (<code>extract: tar.*</code>) through its <strong>extract sentinel</strong> <code>.zap_remote_hash</code> file in the destination recording a digest of the tarball pin
and the extract form; a <code>build</code> through its <strong>provenance sidecar</strong> <code>&lt;output>.zap-build</code>, recording a digest of the source pin and how it is built
(<code>extract</code>, <code>run</code>, <code>cwd</code>, <code>env</code>); an <code>apt_repo</code> <a>detection.md</a> <a>detection.md</a>.</p><h2>Verification</h2><p>A <code>build</code> source that declares <code>verify</code> <strong>before</strong> the archive is cached or pinned, so a tampered fetch never becomes a
pin; a cache hit re-hashes the bytes against the pin instead. The fields and
the trust argument: <a>resources.md</a>.</p><h2>What the lock does not cover</h2><p> <code>remote</code> file, <code>build</code> source, or <code>apt_repo</code> key. A <code>package</code> is detected by the manager's query through
the package manager; an <code>installer</code> by its <code>check</code> path. Drift detection for
every other kind is the kind's own live reads.</p><h2>On-disk state</h2><p>Zap keeps its own working state under <code>~/.zap</code>, or <code>$ZAP_HOME</code>, separate from
the config and the env file. Either path must be absolute; an empty <code>ZAP_HOME</code> <code>cache/</code> and
everything under it, <code>ssh/</code>) is yours alone (mode <code>700</code>) and every file it
writes there is <code>600</code>; <code>bin/</code> is the installer's, and yours. Zap tightens a state
directory it finds looser, and refuses to run (exit 2) over one that is a
symlink, isn't a directory, belongs to another user, or can't be opened, since
the records in it decide what a wetrun may execute:</p><table><thead><tr><th>Path</th><th>Holds</th></tr></thead><tbody><tr><td><code>bin/zap</code></td><td>the installed binary</td></tr><tr><td><code>bin/fgro</code></td><td>where <a>install.md</a> suggests keeping the gro <code>ZAP_GRO</code> names, apart from Gro's build output; Zap never writes it</td></tr><tr><td><code>cache/&lt;config-slug>/last_run/&lt;host>.json</code></td><td>the last-run report for this config on this host, latest only. A host that isn't a safe file name (a path separator, say) is filed as <code>host-&lt;short-hash>.json</code>. No report is kept for a host that resolves through a masked reference.</td></tr><tr><td><code>cache/&lt;config-slug>/deploy_preview/&lt;host>.json</code></td><td>the deploy preview for this config on this host: the <code>plan_hash</code> the last <code>zap deploy</code> dry run (or refused wetrun) showed, when, and which pass. Withdrawn by a deploy wetrun before its first step.</td></tr><tr><td><code>cache/&lt;config-slug>/eval/</code></td><td>the eval cache: the config's evaluated JSON beside a manifest of its path, the driver and gro it ran on, each file the evaluation read with its blake3, each path a resolution found empty, and the evaluated JSON's own blake3; an entry is served only for the config it was evaluated from, and only the JSON its manifest names. See <code>ZAP_EVAL_CACHE</code> in <a>cli.md</a>; <code>--no-cache</code> bypasses it.</td></tr><tr><td><code>cache/gro_pins/</code></td><td>gro's blake3, keyed by the file's inode, size and times, so an unchanged gro isn't hashed in full on every command (<a>The toolchain pin</a>)</td></tr><tr><td><code>cache/files/&lt;blake3>/&lt;name></code></td><td>the content cache: bytes for <code>remote</code> files and <code>build</code> sources, by content address, checked against their blake3 on every read</td></tr><tr><td><code>ssh/</code></td><td>SSH <code>ControlMaster</code> sockets for remote targets (<a>targets.md</a>)</td></tr></tbody></table><p><code>bin/</code> is always <code>~/.zap/bin</code>: <code>cargo xtask install</code> doesn't read <code>ZAP_HOME</code>.</p><p><code>ZAP_GRO</code>, which names the gro every config is evaluated with, is held
tighter than <code>ZAP_HOME</code>: it must be an absolute path, and an empty one is an
error (exit 2), not an unset one, since it names what runs your config
(<a>install.md</a>). Under <code>sudo</code>, the state home, pin
cache included, is the one <code>sudo</code>'s <code>HOME</code> gives Zap.</p><p>None of this is part of the declared state or the plan hash, and none of it
stands in for reading the target. <code>zap.lock</code> is the exception by design: it
lives next to <code>zap.ts</code> and is committed, because it records intent.</p>`,1);function _(o,_){te(_,!0);let v=h(`lock`);u(`3uxscg`,t=>{e(()=>{n.title=`The lock file and Zap's state — zap`})}),m(o,{get tome(){return v},children:(e,n)=>{p(e,{children:(e,n)=>{var o=ne(),l=t(o),u=i(r(l),2);u.nodeValue=` holds, the commands that move it, and what Zap keeps under
`;var te=i(u,3);d(),a(l);var p=i(l,2);c(p,`id`,`the-toolchain-pin`);var m=i(p,2);g(m,{lang:`json`,dangerous_raw_html:`<span class="token_punctuation">{</span>
  <span class="token_property">"version"</span><span class="token_operator">:</span> <span class="token_number">4</span><span class="token_punctuation">,</span>
  <span class="token_property">"toolchain"</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>
    <span class="token_property">"gro_blake3"</span><span class="token_operator">:</span> <span class="token_string">"…"</span>
  <span class="token_punctuation">},</span>
  <span class="token_property">"entries"</span><span class="token_operator">:</span> <span class="token_punctuation">{}</span>
<span class="token_punctuation">}</span>`});var h=i(m,2);g(h,{lang:null,content:`$ zap lock
pinned gro d5d10656aab9b1126949c67260afe0f06fbb208230306efd245186f2c4462c22
wrote zap.lock (no eligible resources)`});var _=i(h,2),v=i(r(_)),re=i(r(v),5);re.nodeValue=` at the pinned one.
`,d(4),a(v),d(),a(_);var y=i(_),ie=i(r(y),3);c(ie,`href`,`#on-disk-state`),d(),a(y);var b=i(y),ae=i(r(b),26);ae.nodeValue=`
included.`,a(b);var x=i(b);c(x,`id`,`two-kinds-of-fetched-content`);var S=i(x,4);c(S,`id`,`what-an-entry-holds`);var C=i(S);g(C,{lang:`json`,dangerous_raw_html:`<span class="token_punctuation">{</span>
  <span class="token_property">"version"</span><span class="token_operator">:</span> <span class="token_number">4</span><span class="token_punctuation">,</span>
  <span class="token_property">"toolchain"</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>
    <span class="token_property">"gro_blake3"</span><span class="token_operator">:</span> <span class="token_string">"…"</span>
  <span class="token_punctuation">},</span>
  <span class="token_property">"entries"</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>
    <span class="token_property">"pgdg"</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>
      <span class="token_property">"kind"</span><span class="token_operator">:</span> <span class="token_string">"apt_key"</span><span class="token_punctuation">,</span>
      <span class="token_property">"config_hash"</span><span class="token_operator">:</span> <span class="token_string">"…"</span><span class="token_punctuation">,</span>
      <span class="token_property">"blake3"</span><span class="token_operator">:</span> <span class="token_string">"…"</span>
    <span class="token_punctuation">},</span>
    <span class="token_property">"zig"</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>
      <span class="token_property">"kind"</span><span class="token_operator">:</span> <span class="token_string">"remote_file"</span><span class="token_punctuation">,</span>
      <span class="token_property">"config_hash"</span><span class="token_operator">:</span> <span class="token_string">"…"</span><span class="token_punctuation">,</span>
      <span class="token_property">"blake3"</span><span class="token_operator">:</span> <span class="token_string">"…"</span>
    <span class="token_punctuation">}</span>
  <span class="token_punctuation">}</span>
<span class="token_punctuation">}</span>`});var w=i(C),T=i(r(w),25);T.nodeValue=`
declaration. It leaves out what doesn't change what the pin is the pin for: the
resource's identity (`;var oe=i(T,8);oe.nodeValue=` credential, and a
`,d(6),a(w);var E=i(w),se=i(r(E),2);se.nodeValue=` can write a matching
`,d(2),a(E);var D=i(E),ce=i(r(D),2),le=i(ce);le.nodeValue=` (by its use as an
`,d(6),a(D);var O=i(D),k=i(r(O)),ue=i(r(k),10);ue.nodeValue=` print a
`,d(4),a(k),d(),a(O);var A=i(O),j=i(r(A),2);j.nodeValue=` that carries the value of a
`;var M=i(j,2);M.nodeValue=` the config also uses is hashed with that part as
`;var N=i(M,12);N.nodeValue=`
don't mint an entry whose URL or path holds a non-secret reference, and name the
variable to set. Such an entry already in the lock is still checked: an address
that matches reads current, and only one that changed reads unverifiable, naming
the variable, since the change may be the secret's. A value that carries a secret
under an ordinary name (a `;var de=i(N,12);de.nodeValue=`
block are hashed as declared: a reference there counts as the reference, whatever
its value, so the entry moves only when the declaration does.`,a(A);var P=i(A);c(P,`id`,`standing`);var F=i(P,3),I=i(r(F),9);I.nodeValue=` banner for the same findings.
`;var L=i(I,4);L.nodeValue=`
wetrun's preflight, with exit 2 (`;var fe=i(L);d(),a(F);var R=i(F);c(R,`id`,`who-writes-who-reads`);var z=i(R),pe=i(r(z),4);pe.nodeValue=`, which sets it. Every other command but
`,d(2),a(z);var B=i(z),V=i(r(B),8);V.nodeValue=` merge into the
file as it stands when they hold it, so neither loses entries another wrote;
`;var me=i(V,6);me.nodeValue=`) for a user who can't write it, rather than
replaced, and a lock Zap can't create says its directory isn't writable. A
`,d(2),a(B);var H=i(B),U=r(H),W=i(r(U),3);W.nodeValue=` tracked pin over the
network, the one network read a dry run does, and reports it as
`;var he=i(W,2);he.nodeValue=`. A wetrun writes the resolved lock
before executing, so an apply is never recorded without its intent. A
`,d(4),a(U);var G=i(U),ge=i(r(G),3);ge.nodeValue=` refuses (exit 2) and
`,d(4),a(G);var _e=i(G,4),ve=i(r(_e),5);ve.nodeValue=`, held out of the
changeset, exit 1 (the preflight bails with exit 2), so a stale pin can't make
`,d(4),a(_e),a(H);var ye=i(H);c(ye,`id`,`what-detection-compares`);var K=i(ye),be=i(r(K),6);be.nodeValue=`, a
`;var xe=i(be,6);xe.nodeValue=`,
`;var Se=i(xe,12);Se.nodeValue=`'s key by the blake3 of the key
file's bytes against its pin. A pin change re-extracts, rebuilds, or reinstalls
the key, and so does an edit to what the digest covers. The details are in
`;var Ce=i(Se),we=i(Ce);we.nodeValue=` and
`;var Te=i(we);d(),a(K);var Ee=i(K);c(Ee,`id`,`verification`);var q=i(Ee),De=i(r(q),4);De.nodeValue=` (minisign) has its signature checked
`;var Oe=i(De,3);d(),a(q);var ke=i(q);c(ke,`id`,`what-the-lock-does-not-cover`);var J=i(ke),Ae=r(J);Ae.nodeValue=`Package versions, installer versions, and anything else that isn't a tracked
`,d(12),a(J);var je=i(J);c(je,`id`,`on-disk-state`);var Y=i(je),Me=i(r(Y),6);Me.nodeValue=`
counts as unset. Every directory Zap keeps state in (the root, `,d(10),a(Y);var X=i(Y),Ne=i(r(X)),Z=i(r(Ne)),Pe=i(r(Z)),Fe=i(r(Pe));d(3),a(Pe),a(Z);var Q=i(Z,3),Ie=i(r(Q)),Le=i(r(Ie),3);d(3),a(Ie),a(Q);var $=i(Q),Re=i(r($)),ze=i(r(Re));c(ze,`href`,`#the-toolchain-pin`),d(),a(Re),a($);var Be=i($,2),Ve=i(r(Be)),He=i(r(Ve),3);d(),a(Ve),a(Be),a(Ne),a(X);var Ue=i(X,2),We=i(r(Ue),4);d(7),a(Ue),d(),ee((e,t,n,r,i,a,o,s,l,u)=>{c(te,`href`,e),c(ce,`href`,t),c(fe,`href`,n),c(Ce,`href`,r),c(Te,`href`,i),c(Oe,`href`,a),c(Fe,`href`,o),c(Le,`href`,s),c(He,`href`,l),c(We,`href`,u)},[()=>f(`docs/concepts#the-lock-file`),()=>f(`docs/env#secrets`),()=>f(`docs/cli`),()=>f(`docs/detection#content-is-compared-by-digest`),()=>f(`docs/detection#build-exact-provenance-not-a-version-string`),()=>f(`docs/resources#verification`),()=>f(`docs/install#getting-gro`),()=>f(`docs/cli#environment-variables-zap-reads`),()=>f(`docs/targets#how-zap-reaches-a-remote-host`),()=>f(`docs/install#getting-gro`)]),s(e,o)},$$slots:{default:!0}})},$$slots:{default:!0}}),l()}export{_ as t};