import{K as e,Q as t,Y as n,Z as r,et as i,ht as a,j as o,k as s,l as c,lt as l,m as u,mt as d,q as f,ut as p}from"./qzjbwbTS.js";import{t as m}from"./hWJyV7ZK.js";import{t as h}from"./Bk6YI9cY.js";import{t as g}from"./Ca6ZD5hg.js";import{n as _}from"./D7P638yv.js";import{t as v}from"./CBF1pNwD.js";import"./CMLJYHjj.js";var y=o(`<p> <a target="_blank" rel="noopener">fuz.dev/contributing</a>. To install Zap for
use, see <a>install.md</a>.</p><h2>Builds</h2><table><thead><tr><th>Command</th><th>Produces</th></tr></thead><tbody><tr><td><code>cargo xtask install</code></td><td>a release build at <code>~/.zap/bin/zap</code>, the binary on your <code>PATH</code></td></tr><tr><td><code>cargo build -p zap</code></td><td>a debug binary at <code>target/debug/zap</code></td></tr><tr><td><code>cargo xtask build-musl</code></td><td>static binaries for <code>x86_64</code> and <code>aarch64</code> Linux at <code>target/&lt;triple>/release/zap</code>, with no glibc dependency (needs <code>zig</code> and <code>cargo-zigbuild</code>); evaluating a config still needs a <code>gro</code> that runs on that machine</td></tr></tbody></table><h2>Checks</h2><!><p>CI runs each of these as a gate, a warning from clippy or rustdoc included, and
runs the suite a second time under <code>umask 000</code>, since a mode the tests assert is
only as strict as the umask their files are made under.</p><p>Run <code>npm ci</code> before <code>gro check</code> <code>cargo xtask install</code>: the <code>zap</code> on your <code>PATH</code> is whatever was last installed,
and a stale one mis-plans in ways that look like config bugs.</p><p>Format with the packages named, never <code>cargo fmt --all</code>: rustfmt follows the
path dependencies into the sibling <code>fuz</code> checkout and would reformat its files.</p><h3>The hermetic suites</h3><p> <code>required_programs</code> test fails there instead, unless <code>ZAP_TEST_ALLOW_NO_&lt;NAME>=1</code> </p><table><thead><tr><th>Crate</th><th>Programs</th></tr></thead><tbody><tr><td><code>zap</code></td><td><code>gro</code> (<code>ZAP_GRO</code>), <code>git</code></td></tr><tr><td><code>zap_core</code></td><td><code>gro</code> (<code>ZAP_GRO</code>), <code>busybox</code>, <code>git</code>, <code>setfacl</code>, <code>getfacl</code></td></tr><tr><td><code>xtask</code></td><td><code>openssl</code>, <code>curl</code>, <code>busybox</code></td></tr></tbody></table><p>The <code>busybox</code> is Debian's or Ubuntu's <code>busybox</code> <code>busybox-static</code> runs its own applets before it looks at <code>PATH</code>, where the tests put
their stand-in commands, so <code>zap_core</code>'s <code>required_programs</code> refuses it.</p><p><code>gro</code> is the one not looked up on <code>PATH</code>: the tests that evaluate a config run
the gro <code>ZAP_GRO</code> names, by absolute path
(<code>ZAP_GRO=/abs/path/to/gro cargo test --workspace</code> <code>zap config validate</code> e2e needs <code>ZAP_GRO</code> and a built <code>target/debug/zap</code> <code>cargo build -p zap</code>), and skips without them. Legs that need <code>fakeroot</code> run
only where it is installed; a missing one is noted on stderr (<code>--nocapture</code>) and
the test passes.</p><p>CI has no <code>gro</code> to give the suite (its <code>gro check</code> runs the Node gro,
through <code>npx</code>), so the tests that evaluate a config, and the e2e, don't run
there: CI sets <code>ZAP_TEST_ALLOW_NO_GRO=1</code>, and the e2e
reports itself skipped. Run them locally with <code>ZAP_GRO</code> set before you push a
change to config evaluation.</p><p> <a>testing.md</a> for the VMs, <a>differential.md</a> <code>zap</code> builds on them.</p><h2>Adding a resource kind</h2><p>A new kind touches every crate; the module maps are <code>crates/zap_types/CLAUDE.md</code> <code>crates/zap_core/CLAUDE.md</code>.</p><ol><li><strong>Schema</strong>: in <code>crates/zap_types/src/schema/</code>, the <code>ResourceKind</code> variant
(<code>mod.rs</code>) and its payload struct (<code>resources.rs</code>). <code>tests/fidelity.rs</code> guards
the round trip.</li><li><strong>Detection</strong>: <code>crates/zap_types/src/observe/&lt;kind>.rs</code> <code>queries</code> and a pure <code>interpret</code> returning a <code>Detection</code> <code>Observed::for_resource</code> (<code>crates/zap_core/src/resource/detect/observed.rs</code>;
the match is exhaustive, so a missing arm fails to compile). Every kind is read
live on every pass.</li><li><strong>Execution</strong>: the kind's arm in <code>change_commands</code> <code>crates/zap_core/src/resource/execute.rs</code> <code>run_change</code>'s match dispatches on: a kind with command steps runs them, a
native one gets an arm in <code>run_native</code>, and <code>file</code> and <code>build</code> have their own
executors.</li><li><strong>Steps and hashing</strong>: <code>crates/zap_types/src/plan/steps/&lt;kind>.rs</code>, with inline
command goldens, and the field selection in <code>crates/zap_types/src/config_hash.rs</code>.</li><li><strong>Builder</strong>: <code>src/lib/zap.ts</code>, <code>src/lib/schema.ts</code> <code>RESOURCE_TYPES</code> (<code>crates/zap_core/src/config/driver.js</code>); a test fails when it
and <code>ResourceType</code> differ.</li><li><strong>Tests</strong>: detection goldens (<code>crates/zap_core/tests/fixtures/detection/</code>) and the
fidelity round trip.</li><li><strong>Docs</strong>: the kind's entry in <a>resources.md</a>.</li></ol><h2>Recipes</h2><p> <a>recipes.md</a>.</p>`,1);function b(o,b){p(b,!0);let x=_(`contributing`);u(`1tq343v`,t=>{e(()=>{n.title=`Contributing — zap`})}),g(o,{get tome(){return x},children:(e,n)=>{h(e,{children:(e,n)=>{var o=y(),l=t(o),u=r(l);u.nodeValue=`How to build, check, and test Zap when you are changing it. The project-wide
guidelines and code of conduct are at
`;var p=i(u);c(p,`href`,`https://www.fuz.dev/contributing`);var h=i(p,2);d(),a(l);var g=i(l);c(g,`id`,`builds`);var _=i(g,2);c(_,`id`,`checks`);var b=i(_);v(b,{lang:`sh`,dangerous_raw_html:`cargo clippy --workspace --all-targets -- -D warnings   <span class="token_comment"># the engine's lints</span>
cargo <span class="token_builtin">test</span> --workspace                   <span class="token_comment"># the engine's suite</span>
gro check                                <span class="token_comment"># the site and the TypeScript surface</span>
cargo fmt -p zap -p zap_core -p zap_types -p xtask   <span class="token_comment"># format the engine</span>
cargo xtask check-release                <span class="token_comment"># production binaries link no test or audit crate</span>
RUSTDOCFLAGS=<span class="token_string">'-D warnings'</span> cargo doc --workspace --no-deps --all-features --document-private-items  <span class="token_comment"># the docs build</span>`});var x=i(b,2),S=i(r(x),4);S.nodeValue=`. After an engine change, run
`,d(6),a(x);var C=i(x,2);c(C,`id`,`the-hermetic-suites`);var w=i(C),T=r(w);T.nodeValue=`Nothing in them reaches a remote host. A test that runs an external program
checks nothing where the program is missing, so each crate's
`;var E=i(T,4);E.nodeValue=`
says the absence is expected:`,a(w);var D=i(w,2),O=i(r(D),4);O.nodeValue=` package. The shell of
`,d(8),a(D);var k=i(D),A=i(r(k),7);A.nodeValue=`). The site's
`;var j=i(A,6);j.nodeValue=`
(`,d(6),a(k);var M=i(k,2),N=r(M);N.nodeValue=`Validating against real machines is separate:
`;var P=i(N),F=i(P,2),I=i(F);I.nodeValue=`
for the harness that compares two `,d(2),a(M);var L=i(M);c(L,`id`,`adding-a-resource-kind`);var R=i(L),z=i(r(R),2);z.nodeValue=`
and `,d(2),a(R);var B=i(R),V=i(r(B)),H=i(r(V),3);H.nodeValue=`, typed read-only
`;var U=i(H,6);U.nodeValue=`, wired in
`,d(4),a(V);var W=i(V),G=i(r(W),3);G.nodeValue=`
(`;var K=i(G,2);K.nodeValue=`; the match is exhaustive), which
`,d(8),a(W);var q=i(W,2),J=i(r(q),5);J.nodeValue=`, and the driver's
`,d(6),a(q);var Y=i(q,2),X=i(r(Y),2);d(),a(Y),a(B);var Z=i(B);c(Z,`id`,`recipes`);var Q=i(Z),$=r(Q);$.nodeValue=`The shipped recipes follow the design rules in
`;var ee=i($);d(),a(Q),f((e,t,n,r,i)=>{c(h,`href`,e),c(P,`href`,t),c(F,`href`,n),c(X,`href`,r),c(ee,`href`,i)},[()=>m(`docs/install`),()=>m(`docs/testing`),()=>m(`docs/differential`),()=>m(`docs/resources`),()=>m(`docs/recipes#design-rules`)]),s(e,o)},$$slots:{default:!0}})},$$slots:{default:!0}}),l()}export{b as t};