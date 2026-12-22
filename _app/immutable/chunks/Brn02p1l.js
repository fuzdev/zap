import{K as e,Q as ee,Y as te,Z as t,et as n,ht as r,j as i,k as ne,l as a,lt as o,m as s,mt as c,q as re,ut as l}from"./qzjbwbTS.js";import{t as u}from"./hWJyV7ZK.js";import{t as ie}from"./Bk6YI9cY.js";import{t as d}from"./Ca6ZD5hg.js";import{n as f}from"./D7P638yv.js";import{t as p}from"./CBF1pNwD.js";import"./CMLJYHjj.js";var ae=i(`<p>A Zap config (<code>zap.ts</code>) declares <strong>resources</strong>: typed descriptions of desired
machine state. Zap detects the live state, compares it to the declared
resources, and applies the smallest set of changes that converges them. Each
resource has a stable <code>id</code>, an optional <code>name</code>, an optional <code>depends_on</code> list,
and a kind, set by the builder method you call (it becomes the <code>type</code> in the JSON
the config evaluates to).</p><!><h2>Resource types</h2><table><thead><tr><th>Builder method</th><th>Type</th><th>What it declares</th></tr></thead><tbody><tr><td><code>zap.pkg</code></td><td><code>package</code></td><td>an OS package, through the target's package manager</td></tr><tr><td><code>zap.apt_repo</code></td><td><code>apt_repo</code></td><td>an apt source list and its signing key</td></tr><tr><td><code>zap.script</code></td><td><code>script</code></td><td>a command gated by an idempotency <code>check</code></td></tr><tr><td><code>zap.installer</code></td><td><code>installer</code></td><td>a script fetched with <code>curl</code> and run by a shell, gated by a <code>check</code></td></tr><tr><td><code>zap.user</code></td><td><code>user</code></td><td>a Unix user: shell, home mode, SSH keys, sudo</td></tr><tr><td><code>zap.directory</code></td><td><code>directory</code></td><td>a directory at <code>path</code>, with mode and owner</td></tr><tr><td><code>zap.file</code></td><td><code>file</code></td><td>a file with inline, template, source, or remote content</td></tr><tr><td><code>zap.link</code></td><td><code>link</code></td><td>a symlink from <code>path</code> to <code>target</code></td></tr><tr><td><code>zap.service</code></td><td><code>service</code></td><td>a system service: enabled, started, stopped</td></tr><tr><td><code>zap.database</code></td><td><code>database</code></td><td>a PostgreSQL database and its role</td></tr><tr><td><code>zap.swap</code></td><td><code>swap</code></td><td>a swap file in <code>/etc/fstab</code></td></tr><tr><td><code>zap.firewall</code></td><td><code>firewall</code></td><td>default policies and allow rules</td></tr><tr><td><code>zap.verify</code></td><td><code>verify</code></td><td>detection-time assertions, with no execution of its own</td></tr><tr><td><code>zap.pipeline</code></td><td><code>pipeline</code></td><td>an ordered imperative workflow of steps</td></tr><tr><td><code>zap.build</code></td><td><code>build</code></td><td>a verified source archive, built and installed</td></tr></tbody></table><p>Each section below gives the resource's purpose, its fields, and any structure
specific to the type. In path fields, references resolve against the
operator environment, and <code>~</code> and <code>$HOME</code> resolve against the target's home.
Both happen when Zap reads or changes the machine, and the plan holds both as
written (<a>env.md</a>).</p><h3>One resource per thing</h3><p>Two resources that manage one thing would undo each other on every apply, so a
config that declares them doesn't validate; the message names both ids and the
thing. What a resource manages:</p><table><thead><tr><th>Type</th><th>Manages</th></tr></thead><tbody><tr><td><code>file</code>, <code>directory</code>, <code>link</code>, <code>swap</code></td><td>its <code>path</code></td></tr><tr><td><code>build</code></td><td>its <code>output</code> and the record beside it</td></tr><tr><td><code>apt_repo</code></td><td>its key file and its list file</td></tr><tr><td><code>user</code></td><td>the account, its <code>~/.ssh</code> directory and <code>authorized_keys</code> when <code>ssh_keys</code> is set, and its sudoers file when <code>sudo</code> is set</td></tr><tr><td><code>service</code></td><td>the service</td></tr><tr><td><code>database</code></td><td>the database (several databases may share a role)</td></tr><tr><td><code>firewall</code></td><td>the machine's firewall (a config declares at most one), and under nftables <code>/etc/nftables.nft</code></td></tr></tbody></table><p>A <code>package</code>, a <code>script</code>, an <code>installer</code>, a <code>pipeline</code>, and a <code>verify</code> manage
nothing exclusive, so the same package may be declared twice. Two resources
at one path conflict even when they declare the same thing, so a directory two
recipes both need is declared once. Paths are
compared as written, after <code>//</code>, <code>/./</code>, and a trailing <code>/</code> <code>$HOME</code> is read as <code>~</code>; two spellings that only meet on the machine (<code>~/x</code> <code>/home/ops/x</code>, a <code>..</code> component, <code>nginx</code> and <code>nginx.service</code>) aren't caught.</p><h3>URLs</h3><p>A URL in a config is <code>https://</code> with a host, and holds no <code>user:password@</code> <code>auth</code>, where it is a reference). Any other scheme is
refused, <code>http://</code> and <code>file://</code> included, when the config is read and again on
the resolved value when the URL holds a reference. For the URLs Zap itself
fetches (a <code>remote</code> file's, a <code>build</code> <code>apt_repo</code>'s <code>key_url</code>), <code>http://</code> is accepted for a loopback host
(<code>localhost</code>, <code>127.0.0.0/8</code>, <code>[::1]</code>), which is what a local mirror or a test
uses. A redirect is followed only to another <code>https://</code> URL; a fetch that has
stayed on loopback may be redirected on loopback. The URL the target fetches
(<code>installer.url</code>) is <code>https://</code> only.</p><h3>Account names</h3><p><code>username</code>, <code>groups</code>, and every <code>owner</code> and <code>group</code> <strong>name</strong>, such as <code>'deploy'</code>, not a numeric uid or gid. Zap compares ownership
against the name from <code>stat</code>, so a numeric value is rejected when the config is
read.</p><p>The name must be a portable Unix account name: a lowercase letter or <code>_</code>, then
lowercase letters, digits, <code>_</code>, or <code>-</code>, optionally ending in <code>$</code> <code>useradd</code> default on Debian and Alpine. Anything else (an uppercase letter, a
space, <code>/</code>, a comma, a backslash) is rejected there too. The name is
interpolated into <code>awk</code>, <code>usermod -aG</code>, a sudoers drop-in, and <code>/home/&lt;name></code> </p><h2><code>package</code></h2><p>An OS package, installed through the target's package manager: <strong>apt</strong> <strong>apk</strong> (Alpine). The other managers (<code>pacman</code>, <code>brew</code>) parse
but have no backend, so their packages detect as undetermined; the TypeScript
types (<code>PackageManager</code>) name only <code>apt</code> and <code>apk</code>.</p><!><ul><li><code>from</code> <code></code>. The target's <code>package_manager</code> selects the entry. A name
takes no reference; see <a>Package names</a>.</li><li><code>check</code> <code>/</code>, <code>~</code>, or <code>$HOME</code> is a path, and its references resolve; anything
else is a command, run as written, and takes no reference. With no <code>check</code>, a
package with no entry for the target's <code>package_manager</code>, or a target that
declares none, holds (<code>undetermined</code>).</li></ul><p>Installs are batched, after an automatic cache-update step. A package that waits
on another resource that waits on a package installs in a later batch
(<code>batch-install-&lt;manager>-2</code>, …), after that resource. Detection is by
existence through the manager's query: a package held back, or installed for any
architecture, is installed. A query that fails (the database unreadable, the
tool missing) holds the package as undetermined rather than reading it missing.</p><h3>Package names</h3><p>A name is one word in the manager's syntax: a letter or a digit, then letters,
digits, and <code>+ . _ - = ~ : / @</code>, not ending in <code>-</code>. Zap writes it into the
manager's command line unquoted, so a space or a shell character is refused.
The form decides what reads as installed:</p><table><thead><tr><th>Form</th><th>Manager</th><th>Installed when</th></tr></thead><tbody><tr><td><code>name</code></td><td>apt, apk</td><td>the query finds it, at any version</td></tr><tr><td><code>name=version</code></td><td>apt</td><td>it is at exactly that version, epoch and revision included. apt upgrades to it and refuses to downgrade to it, which fails the step.</td></tr><tr><td><code>name/suite</code></td><td>apt</td><td><code>name</code> is installed; the suite chooses where a first install comes from</td></tr><tr><td><code>name:arch</code></td><td>apt</td><td>it is installed for that architecture; a package built for every architecture (<code>all</code>) counts as the target's own</td></tr><tr><td><code>name=version</code>, <code>name~version</code></td><td>apk</td><td>the installed version matches, as apk compares them</td></tr><tr><td><code>name@tag</code></td><td>apk</td><td><code>name</code> is installed; the tag chooses where a first install comes from</td></tr></tbody></table><p>A version and a suite together name no package apt knows. Refused, because the
query would never find the package installed or the form isn't one word:</p><ul><li>apt: an empty version (<code>name=</code>) or architecture (<code>name:</code>); <code>name:any</code> <code>name:native</code>, which apt resolves to an architecture and dpkg records no
package under; <code>name:all</code>, which apt reads as the native architecture while
dpkg records <code>all</code> only for a package built for every one (name the
architecture, or none); an architecture that isn't one word of lowercase
letters, digits, and <code>-</code>.</li><li>apk: <code>name>=1.2</code>, <code>!name</code>, <code>.name</code>; a version operator with nothing after it
(<code>name=</code>, <code>name~</code>, <code>name==</code>, <code>name@tag=</code>), which apk's query reads installed
whether or not it is and <code>apk add</code> refuses.</li></ul><p>A trailing <code>+</code> is part of the name, since Debian has packages named so
(<code>memtest86+</code>). apt's own <code>name+</code> install marker on a package with no <code>+</code> </p><h2><code>apt_repo</code></h2><p>An apt repository: a GPG signing key plus a sources-list entry. Zap installs
the key, writes the <code>.list</code> file, and injects <code>signed-by=&lt;key_path></code> into the
source line automatically, so the key and the repo can't drift apart.</p><!><ul><li><code>key_url</code> (required): the URL Zap fetches the GPG signing key from
(<a>URLs</a>). It may carry a reference.</li><li><code>key_blake3</code> (optional): the key's pin, the blake3 of its bytes, 64 lowercase
hex. Without it the pin is tracked in <code>zap.lock</code> <a>lock.md</a>).</li><li><code>source</code> (required): the <code>deb</code> or <code>deb-src</code> source line. <code>signed-by=</code> is
injected from <code>key_path</code>.</li><li><code>key_path</code> <code>/usr/share/keyrings/&lt;id>.asc</code>.</li><li><code>list_file</code> (optional): the <code>.list</code> <code>/etc/apt/sources.list.d/&lt;id>.list</code>. The list is installed whole, mode <code>644</code>.</li></ul><p><code>key_path</code> and <code>list_file</code> take no reference; <code>key_url</code> may carry one. Each of
the two paths is absolute and holds no whitespace and none of <code>"</code>, <code>$</code>, a
backtick, or <code>\\</code>.</p><p><code>source</code> is written through a shell with <code>/etc/os-release</code> <code>deb … $VERSION_CODENAME main</code> resolves to <code>bookworm</code>, <code>noble</code>, and so on, on
the target. <code>key_path</code> <code>list_file</code> is passed literally; <code>key_url</code> is fetched by Zap on the operator's
machine and never reaches the target. The detector resolves <code>source</code> <code>source</code> takes no reference.</p><p>The key is pinned content, like a <code>remote</code> file's. Zap fetches it on the
operator's machine, checks the bytes against the pin, and installs those bytes
whole at <code>key_path</code>, mode <code>644</code>, owned by <code>root:root</code>: staged beside the key,
checked against their SHA-512, and renamed over it, so the live key is only
ever replaced by the pinned bytes. A fetch whose bytes aren't the pin's fails
the change before anything on the target is touched, naming both digests:</p><!><p>Detection reads the key and compares its blake3 with the pin: a key that
isn't the pinned bytes drifts (<code>signing key differs from its pin</code>), and the
apply installs the pinned one. A rotated upstream key is not drift until the
pin moves: <code>zap update &lt;id></code> fetches the key again and advances the pin, which
shows in the lock's diff. A key with no pin yet is held (<code>undetermined</code>) by the
read-only commands, a dry <code>apply</code> <code>zap.lock</code> before it runs, as for any tracked content. A <code>key_path</code> that is a
symbolic link, a hard link, or not a regular file, or a key over 1 MiB, is held
too: its bytes aren't compared.</p><h2><code>script</code></h2><p>An imperative command guarded by an idempotency <code>check</code>. Zap runs <code>check</code> first.
An exit code of 0 means the script is already applied and <code>run</code> is skipped.
Otherwise <code>run</code> executes.</p><!><ul><li><code>check</code> (required): a command whose exit 0 means "already applied", which
skips <code>run</code>.</li><li><code>run</code> (required): the command run when <code>check</code> fails.</li><li><code>cwd</code> (optional): the working directory for <code>check</code> and <code>run</code>. An absolute
path, taken as written: a reference is rejected when the config is read, and
a <code>~</code> or a relative path by the structural gate.</li><li><code>env</code> (optional): extra environment for the whole of <code>check</code> and <code>run</code>.
Values resolve references and can hold any byte but NUL (and the two
characters Zap marks a reference with, U+FDD0 and U+FDD1), so <code>env</code> is how a
script takes a value with a <code>'</code> <code>__zap_</code>.</li></ul><p>The <code>check</code> carries the whole idempotency contract. Make it precise, or the
script runs on every apply.</p><p><code>cwd</code> and <code>env</code> apply to both commands, the same way on a local target and over
SSH: Zap enters <code>cwd</code>, exports <code>env</code> for the whole command (every command of a
compound sees it), then runs your text on a line of its own. The plan shows
them, and the <code>check</code>, above the command:</p><!><p>A <code>check</code> that can't enter <code>cwd</code> reads as not applied, like any failing check, so
a script whose <code>cwd</code> another resource creates converges in one apply. A <code>run</code> <code>sudo</code> inside either
command resets the environment by default, so <code>env</code> doesn't cross it.</p><h2><code>installer</code></h2><p>Software installed by running a downloaded script, the <code>curl … | sh</code> pattern,
gated by a <code>check</code> so it runs only once. Zap fetches the script whole first and
hands it to the shell only if the fetch succeeded and the script isn't empty, so
a failed download fails the step and nothing runs.</p><!><ul><li><code>url</code> (required): the install script's <code>https://</code> URL (<a>URLs</a>), piped
into <code>shell</code>.</li><li><code>check</code> (required): a path, absolute or beginning with <code>~</code> or <code>$HOME</code>, tested
for existence to confirm installation.</li><li><code>shell</code> (optional): the command the script is piped into (default <code>sh</code> <code>script</code>'s <code>run</code>, so <code>bash -s -- --yes</code> passes arguments.</li></ul><p>An installer executes remote code on the target, so prefer a pinned, trusted
URL. For content that should be verified and pinned, a <code>build</code> or a <code>file</code> <code>remote</code> content is the stronger choice.</p><h2><code>user</code></h2><p> <code>useradd -m -d /home/&lt;username></code>, so the home is <code>/home/&lt;username></code> whatever the
distro's default. Zap then detects and reconciles
each managed attribute independently. An attribute left unset is unmanaged: Zap
neither sets nor reverts it.</p><p>Zap manages a user's home as <code>/home/&lt;username></code>: the paths <code>home_mode</code> <code>ssh_keys</code> act on are derived from the name, not read from the machine. The
cases where that would be wrong fail loudly instead:</p><ul><li>A <code>user</code> with <code>username: 'root'</code>, whose home is <code>/root</code>, is <strong>rejected by the
structural gate</strong> before any run, whatever it declares. Manage root's files
with <code>file</code> and <code>directory</code> resources.</li><li>An existing account whose home in <code>/etc/passwd</code> is anything else, or that has
none there, is <strong>held</strong> (<code>undetermined</code>) when the user declares <code>home_mode</code> <code>ssh_keys</code>, and the reason names the home it found:<!><p>An account that doesn't exist yet has no <code>/etc/passwd</code> home to hold it: Zap
creates it.</p></li><li>What is at <code>/home/&lt;username></code> is read too, without following a link, whether
the account exists or not. <code>useradd</code> leaves a directory already there as it
was, owned by root typically, and copies no skeleton files into it:<ul><li>when Zap creates the account, the creation gives the directory
itself, not what it holds, to the user and its login group after <code>useradd</code> <code>g=$(id -g -- 'deploy') &amp;&amp; sudo chown -h -- 'deploy':"$g" '/home/deploy'</code>, a
no-op when <code>useradd</code> made the directory;</li><li>for an existing account, a directory the user owns or root owns is as
declared and keeps its owner, so a home sshd's <code>ChrootDirectory</code> needs root
to own stays root's;</li><li>a directory owned by any other uid, a live account's or one no account
has, holds the user, existing or not;</li><li>a symbolic link at <code>/home/&lt;username></code> holds the user and is not followed:
Zap acts through no link it didn't make, so a layout that links the home
elsewhere declares neither <code>home_mode</code> nor <code>ssh_keys</code>; anything else that
isn't a directory holds too;</li><li>a <code>/home</code> that is missing, or that the connecting user can't search,
holds the user, naming <code>/home</code>, rather than reading as nothing there.</li></ul><!><p>A user that declares neither <code>home_mode</code> nor <code>ssh_keys</code> isn't read for its
home.</p></li></ul><!><ul><li><code>username</code> (required): the Unix username to manage. It must be a portable
account name; see <a>Account names</a> <code>groups</code> entries follow the same rule.</li><li><code>shell</code> (optional): the login shell, such as <code>/bin/bash</code>. The system default
applies when unset. It takes no reference.</li><li><code>home_mode</code> (optional): the octal mode for the home directory, such as <code>711</code>.</li><li><code>ssh_keys</code> (optional): the SSH <code>authorized_keys</code> <code></code> or <code></code>, never both: an
object with both is rejected before any run. A <code>keys</code> list needs at least one
key, and no entry may be blank. See <a>SSH keys</a>.</li><li><code>sudo</code> (optional): the user's sudo grant. See <a>Sudo</a>.</li><li><code>groups</code> <code>['docker', 'postgres']</code>. It is additive: listed groups are added
(<code>usermod -aG</code>) and groups not listed are left untouched. The primary and
system groups are never stripped. Names only, like <code>owner</code>.</li></ul><h3>SSH keys</h3><p><code>ssh_keys</code> is authoritative. Zap writes <code>authorized_keys</code> to exactly the
declared set and detects drift by comparing the file's content. A key added out
of band is removed on the next apply, and a rotated or removed key is applied
again.</p><p>A key is installed as written and takes no reference; one is rejected
before any run. An entry is one key on one line: an entry that ends in a line
break doesn't validate. A config reads no file but its imports, so for keys that
differ per environment, have the config import them from a module in the project
(<code>export const OPS_KEYS = ['ssh-ed25519 AAAA… ops'];</code>).</p><p>For <code>copy_from</code>, the source user's <code>authorized_keys</code> is the desired content. If
it can't be read, the user is applied again and does not read converged.</p><p>Zap gives the account its <code>~/.ssh</code> (mode <code>700</code>, owned by the user; a symlink
there is refused, not followed) and then writes <code>authorized_keys</code> <strong>as that
user</strong>, mode <code>600</code>, so nothing the user plants in its own <code>.ssh</code> can redirect
the write anywhere the user couldn't already write. A <code>copy_from</code> source is read
as the source user at apply. Other files in <code>.ssh</code> are left as they are.</p><p>Setting <code>ssh_keys</code> also normalizes the account's <code>/etc/shadow</code> <code>*</code>, which means no password and <em>not</em> locked. This is authoritative too: any
other value drifts and converges back to <code>*</code>. That covers:</p><ul><li>a <code>!</code> lock. <code>useradd</code> leaves a passwordless account locked, and Alpine's sshd
refuses pubkey login to a locked account ("account is locked").</li><li>an empty field, which allows passwordless login and is a security hole;</li><li>a set password.</li></ul><h3>Sudo</h3><ul><li><code>'nopasswd'</code> or <code>'password'</code> grants sudo for all commands.</li><li><code></code> restricts
the grant to the listed commands. A spec is written into the file as declared
and takes no reference. The list can't be empty, and a spec can't be blank or
hold a control character (a tab counts): each is rejected when the config is
read. For a grant of every command, write the mode alone. A spec is sudoers
text, so a <code>,</code> in one ends a command and begins another.</li><li><code>false</code> removes the user's sudoers file.</li><li><code>true</code> is rejected at parse. It grants nothing, and would otherwise read as a
removal.</li></ul><p>The sudoers file is installed at mode <code>440</code> only after <code>visudo -c</code> accepts it;
a file <code>visudo</code> rejects is never installed, and the old one stays.</p><h2><code>directory</code></h2><p>A directory at <code>path</code>, with optional managed permissions.</p><!><ul><li><code>path</code> (required): the directory path, absolute or under <code>~</code>. It may carry a
reference, and the value it resolves to is held to the same rule.</li><li><code>mode</code> (optional): the octal mode, such as <code>'755'</code>, <code>7777</code> at most.</li><li><code>owner</code> (optional): the owner.</li><li><code>group</code> (optional): the group.</li></ul><p>Zap makes the directory and any missing parents. Each one it makes, the
directory itself included, takes the owner and group of the nearest directory
that was already there, and mode <code>0755</code> less the writer's umask; then the declared
mode, owner, and group are set. So an owner or group left unset is inherited
from above, and an existing directory keeps its own. Anywhere below a directory
with its sticky bit set or that every account may write (<code>/tmp</code>, <code>/var/tmp</code> <code>/dev/shm</code>), however deep, on the path as written or where its links lead,
nothing is inherited: what Zap makes there is the writer's. On a local target,
directories that take another account's owner, or a group you aren't in, are
made through <code>sudo</code>.</p><p>With a managed mode, owner, or group, a symlink at <code>path</code> reads as drift and
fails the change: Zap sets a directory's attributes on the directory itself and
never through a link. Use <a><code>link</code></a> for a symlink.</p><h2><code>file</code></h2><p>A file with managed content and optional permissions. Content comes from one of
these sources, selected by <code>content.type</code>: <code>inline</code>, <code>template</code>, <code>source</code> <code>remote</code>.</p><p> <code>mkdir -p</code> <a><code>directory</code></a>), and mode <code>0755</code> less the writer's umask; an existing one
is left as it is. A separate <code>directory</code> resource is only needed when the directory
itself wants a managed mode or owner.</p><p>A <code>file</code> is a regular file, written whole: Zap stages the content under a new
name beside it (<code>.zap.XXXXXX</code>, mode <code>600</code> until a declared mode is set), checks
over SSH or <code>sudo</code> that the bytes that arrived are the bytes it sent, sets the declared owner and mode on that staged file, and
renames it into place. So the file never exists at its path with partial
content or the wrong mode, a mode or owner drift rewrites it, and a symlink at
the path is replaced by the file, not followed (a symlink to a directory fails
the change on Alpine; with a managed mode, owner, or group, a symlink there
reads as drift). Use <a><code>link</code></a> for a symlink.</p><p> <code>0644</code> less the writer's umask. A symlink at the path, or a file with a second name (a hard link), keeps nothing; the file that
replaces it is the writer's. Nothing is kept anywhere below a directory with its
sticky bit set or that every account may write (<code>/tmp</code>, <code>/var/tmp</code>, <code>/dev/shm</code>),
however deep, on the path as written or where its links lead: anyone could have
put what is there, or made a directory or a link on the way, so the file is the
writer's.</p><p> <code>file</code> that leaves <code>mode</code> unset over such a file fails the change, with the file
as it was, asking for a declared <code>mode</code>. Zap reads the list with <code>getfacl</code>, else
from the <code>+</code> GNU <code>ls -l</code> prints after the mode; a target with neither, such as
stock Alpine (BusyBox <code>ls</code>, no <code>acl</code> package), can't show one, and there the mode
is kept. On a local target,
keeping an owner or group you can't give, such as another account's file or a
new file in a directory root owns, goes through <code>sudo</code>.</p><p>Declare <code>mode</code>, <code>owner</code>, and <code>group</code> on any file whose content the directory's
owner or group must not read. Without them, a file written into a directory
another account can write can end up readable by that account: it takes that
account's directory's owner and group, or the owner, group, and mode of the file
that account planted at the path. A declared owner and group don't replace a
planted file's mode, so without a <code>mode</code> the content can land readable by
everyone (<a>security.md</a>).</p><!><ul><li><code>path</code> (required): the target path. It may carry a reference and <code>~</code>.</li><li><code>content</code> (required): the content source. See <a><code>content</code></a>.</li><li><code>mode</code> (optional): the octal mode, such as <code>'644'</code>.</li><li><code>owner</code> <a>Account names</a>.</li><li><code>group</code> (optional): the group, as a group name and not a numeric gid.</li><li><code>triggers</code> (optional): ids of <code>service</code> resources notified when this file
changes; naming any other kind doesn't validate. This is
the push side of the trigger model; see <a><code>service</code></a>.</li><li><code>validate</code> <code>sudo nginx -t</code> (exported as <code>NGINX_VALIDATE</code> from <code>recipe_nginx.ts</code> <a>Validated writes</a>.</li></ul><h3>Validated writes</h3><p>With <code>validate</code> set, apply snapshots the file (its bytes, mode, and owner, read
through one open descriptor and held in memory: as root over SSH, and locally
as you, escalating when refused), writes, then runs the
command against the file in place. A symlink at the path, anything there that
isn't a regular file, and a file over 16 MiB can't be snapshotted, so the change
fails before the write. If the check fails, the snapshot goes back as a regular
file with the owner and group the old content had, and its mode without any
set-id or sticky bit the declared <code>mode</code> doesn't carry; a file that didn't
exist is removed; and the change fails. So any service the file <code>triggers</code> is never reloaded onto the
bad config. A write that fails before installing leaves the file as it was, and
restores nothing.</p><p> <code>nginx -t</code> can't check a site file on its own.</p><!><p>What it doesn't cover:</p><ul><li><strong>One file at a time.</strong> Each file is checked against whatever else is on disk.
An edit that has to land in two files at once (renaming a zone one file defines
and another uses) fails the first file's check and rolls it back. Stage the
edit across applies: add the new name, switch the user, drop the old.</li><li><strong>Not yet active.</strong> The check only sees what the parent config loads. An nginx
site in <code>sites-available/</code> isn't checked until its <code>sites-enabled/</code> link exists,
so on a fresh host the first real check is the reload.</li><li><strong>The write-to-restore window.</strong> The rejected content is on disk for one
command's round trip. A run killed inside it leaves that content in place, and
detection reads it as converged, since the bytes match what was declared.</li></ul><p>The last two, plus hand edits on the host, are what a <a><code>verify</code></a> <code>zap deploy</code>'s preflight refuses to ship over it:</p><!><p><code>validate</code> is apply-time behavior, not desired state: detection doesn't read
it, and changing it alone plans no change. It is still part of the declaration:
the last-run report's hash covers it, and so does <code>plan_hash</code> whenever the file
has a change in the plan. The lock's <code>config_hash</code> leaves it out. It is for text config
(<code>inline</code>, <code>template</code>, <code>source</code>), and is rejected on <code>remote</code> content and when
blank.</p><h3><code>content</code></h3><p>The content source is discriminated on <code>type</code>.</p><p><strong><code>inline</code></strong>: literal content, written verbatim.</p><ul><li><code>type</code> (required): <code>'inline'</code>.</li><li><code>content</code> (required): the file's content, installed as declared. It takes
no reference.</li></ul><p><strong><code>template</code></strong>: a <code></code> template with per-variable substitution.</p><ul><li><code>type</code> (required): <code>'template'</code>.</li><li><code>template</code> (required): the template body, with <code></code> placeholders. A
placeholder is a variable's name between the braces and nothing else; braces
around anything that isn't a name (<code></code>) are text.</li><li><code>vars</code> (optional): the values substituted for each <code></code> <code>vars</code> map. A value with no kind is substituted as text, so it has to be safe
where it lands: in a file a shell or systemd's <code>EnvironmentFile=</code> reads, a
value holding a <code>'</code> ends its quoting.</li><li><code>kinds</code> (optional): the kind of value a variable must render to, by its
name. Each key names a variable in <code>vars</code>. A variable not named here declares
no kind: a reference in its value is still held to the <code>text</code> rule, and a
value written out is substituted unchecked.</li></ul><p>Placeholders and variables match one for one: a <code></code> whose name is
letters, digits, and <code>_</code> (not starting with a digit) and that has no variable of
that name doesn't validate, and neither does a variable no placeholder names, so
a misspelled name is caught in either direction. The body is substituted in one
pass and a value is never read again, so a value may hold <code></code> as text; that
is also how a literal <code></code> is written.</p><p>A reference's value can't hold a line break (CR or LF) or a NUL: the files a
template makes are read a line at a time, and a line break in a value would add
a line of its own (another variable in an environment file, another directive
in a config). Detection holds the file and names the variable, and a wetrun is
refused before anything changes.</p><p>Within its line, what a value may hold is the file's grammar: a <code>;</code> or a <code></code> <code></code> ends the directive or the block. A kind
holds a variable's whole rendered value to a form whose alphabet has none of
that:</p><table><thead><tr><th>Kind</th><th>A value is</th></tr></thead><tbody><tr><td><code>text</code></td><td>any one line: no line break, NUL, or reference delimiter; every kind keeps this rule, and a reference's value is held to it with no kind declared</td></tr><tr><td><code>hostname</code></td><td>dot-separated labels of ASCII letters, digits, and <code>-</code>, each 1 to 63 bytes, no leading or trailing <code>-</code>, at most 253 bytes; no trailing dot, wildcard, or <code>_</code></td></tr><tr><td><code>port</code></td><td>a decimal number from 1 to 65535, with no sign or leading zero</td></tr><tr><td><code>path</code></td><td>an absolute path whose names are ASCII letters, digits, <code>.</code>, <code>_</code>, <code>-</code>, <code>+</code>, and <code>@</code>, with no empty, <code>.</code>, or <code>..</code> name</td></tr><tr><td><code>email</code></td><td>a local part of ASCII letters, digits, <code>.</code>, <code>_</code>, <code>%</code>, <code>+</code>, and <code>-</code> (no leading, trailing, or doubled <code>.</code>), an <code>@</code>, and a <code>hostname</code></td></tr><tr><td><code>env_value</code></td><td>a value inside single quotes in an env file: <code>text</code> with no <code>'</code></td></tr></tbody></table><!><p>A value written out is checked when the config is read. One carrying a
reference is checked once it resolves: detection holds the file, and a wetrun
is refused before anything changes, naming the variable and its kind, never the
value. The nginx site and env recipes return their templates whole, with the
kinds of the variables they place (<a>recipes.md</a>).</p><p><strong><code>source</code></strong>: content copied from a file already on the target at apply time.</p><ul><li><code>type</code> (required): <code>'source'</code>.</li><li><code>path</code> (required): a path on the target, absolute or under <code>~</code>. It may carry
a reference.</li></ul><p>The source is read as root over SSH, byte for byte, so a binary file copies
whole. It must be a regular file of its own at that path: a symbolic link there
is never read through, and neither is a directory, a device, or a fifo. Detection
holds the resource on any of them, and apply refuses them with nothing written.
The bytes are held in memory while they are written, so a source larger than
16 MiB is refused at apply.</p><p><strong><code>remote</code></strong>: content fetched from a URL, content-addressed and verified the
same way a <a><code>build</code></a> source is.</p><ul><li><code>type</code> (required): <code>'remote'</code>.</li><li><code>url</code> (required): the fetch location (<a>URLs</a> <a>lock.md</a>.</li><li><code>extract</code> (optional): how the bytes are materialized. <code></code> is the
default; <code></code> extracts an
archive. <code>strip_components</code> lives inside the tar form (beside <code>none</code> it is
rejected), and strips leading path components: <code>1</code> flattens a tarball's single top
directory.</li><li><code>auth</code> (optional): a bearer credential for a private byte host, resolved at
the IO boundary and never hashed. See <a>Remote auth</a>.</li><li><code>blake3</code> (optional): a vendored content pin. Present, the file pins itself;
absent, it tracks through <code>zap.lock</code> <a>lock.md</a>.</li></ul><p><strong>How a remote file is detected.</strong> An unextracted file by digest against the
pinned bytes, an extracted one through its <code>.zap_remote_hash</code> <a>detection.md</a>.</p><p><strong>Placement and ownership.</strong> <code>none</code> <code>/opt/zig</code>) runs under <code>sudo</code>. When <code>extract</code> produces a directory tree, a
declared <code>mode</code>, <code>owner</code>, or <code>group</code> applies to the <strong>top-level</strong> destination
only (a symlink there holds the resource, and nothing is extracted through it).
The extracted contents below it belong to the extracting user, which is root
when the extract escalated, whatever owners the archive records, and carry no
set-id bit on a file and no group or world write bit. The archive is extracted
into a private directory beside the destination, which then takes the
destination's name; a failed extraction leaves the destination as it was. A new
pin replaces the old tree whole, and the new one gets the owner, group, and
mode the old one had (without a set-id or sticky bit) before it takes the name,
so what the resource leaves unset there is kept, and a failure to set them
leaves the old tree in place. Below a directory with its sticky bit set or that
every account may write, nothing is kept, as for a <a><code>file</code></a>: the new tree
is the extracting user's, at the mode <code>mkdir</code> gives it. A replaced tree that
has a POSIX access list (ACL), a default one included, fails the change with the
old tree in place, whatever <code>mode</code> declares; remove the list (<code>setfacl -b</code>) to
let Zap replace it. The archive never sets the destination's mode, whatever it
records for its top directory: a new destination keeps what <code>mkdir</code> gives it. Zap replaces only a tree it extracted (one holding its sentinel) or an
empty directory; a destination holding anything else holds the resource
(<code>undetermined</code>), and nothing is extracted into it. If the whole tree needs a
specific owner, apply it with a <code>script</code> running a recursive <code>chown</code>.</p><p>The swap needs room for the old and the new tree at once, and the archive sits
on the target three times while it extracts: the upload in a private directory
under <code>/tmp</code>, the copy the extraction checks and reads, on the destination's
parent filesystem, and the tree it extracts. A run that is killed
can leave a mode <code>0700</code> <code>.&lt;name>.zap-XXXXXX</code> <code>NAME_MAX</code> can't be extracted.</p><h4>Remote auth</h4><p>For a private byte host, attach a bearer credential. Its token is typically a
reference, resolved on the operator side at fetch time. It is never
written to the content hash, and an empty resolution is an error, not a bogus
request.</p><!><h2><code>link</code></h2><p>A symbolic link at <code>path</code> pointing to <code>target</code>.</p><!><ul><li><code>path</code> (required): the symlink path. It may carry a reference and <code>~</code>.</li><li><code>target</code> (required): what the link points to, resolved the same way.</li></ul><p>A regular file sitting at <code>path</code> reads as absent and is replaced by the link. A
directory there also reads absent, but the step fails rather than putting the
link inside it: move the directory, or point the resource at another path.</p><h2><code>service</code></h2><p>A system service managed through the target's service manager (<strong>systemd</strong> <strong>OpenRC</strong>). It controls whether the service is enabled at boot and whether it
is running, and it can restart or reload in response to other resources
changing. That is the pull side of the trigger model; <a><code>file</code></a> <code>triggers</code> is the push side.</p><!><ul><li><code>service</code> (required): the service name, as the target's service manager knows
it. It takes no reference, and is one word: a letter or a digit, then letters,
digits, and <code>_ . @ : -</code> (<code>nginx</code>, <code>getty@tty1.service</code>). Zap writes it into
the manager's command line unquoted, so a systemd name escaped with a
backslash isn't accepted.</li><li><code>enabled</code> (optional): whether the service is enabled at boot (default <code>true</code>).</li><li><code>running</code> <code>rc-service &lt;svc> zap</code>, since a plain start of a crashed service does nothing. OpenRC reads a
service as crashed when the process its pidfile names isn't running, so a
daemon still running under a stale pidfile gets a second copy beside it.</li><li><code>restart_on</code> (optional): resource ids whose change triggers a restart of
this service: <code>systemctl try-restart</code> <code>rc-service --ifstarted &lt;svc> restart</code> on OpenRC.</li><li><code>reload_on</code> (optional): resource ids whose change triggers a reload of this
service. That is <code>try-reload-or-restart</code> <code>rc-service --ifstarted &lt;svc> reload</code> on OpenRC, where a service that can't
reload fails the step.</li></ul><p> <code>daemon-reload</code>), never its enable or start again. A trigger on a service
declared <code>running: false</code> (its <code>restart_on</code> / <code>reload_on</code> <code>triggers</code> naming it) is a structural error: it could never act.</p><p>The target must declare a <code>service_manager</code>. The structural gate rejects, in
every command, a config with <strong>service intent</strong> on a target that declares none,
and doesn't guess <code>systemctl</code> on a host that may run OpenRC. Service intent is any of:</p><ul><li>a <code>service</code> resource;</li><li>a <code>file</code> with <code>triggers</code>;</li><li><code>deploy.service</code>.</li></ul><p>A declared manager with no backend (<code>launchd</code> <code>undetermined</code>, and their verbs plan as notes, not commands. The TypeScript types
(<code>ServiceManager</code>) name only <code>systemd</code> and <code>openrc</code>.</p><h3>Pending triggers</h3><p>A trigger fires when one of its sources changes in the current plan. On its own,
a failed reload would be lost: the next plan reads the source as converged (its
bytes match) and the service as running (on the old config).</p><p>So Zap keeps a record on the target. Before the first source of a triggered
service runs, apply writes a marker to <code>/var/lib/zap/pending/&lt;service></code> holding
the owed action. It removes the marker only after the service's own change
completes. If the reload fails, or the run dies anywhere in between, the marker
stays, and the next plan fires the action again:</p><!><p>A pending restart outranks a reload fired this run. The markers are read live,
as root, on every plan for a config that declares a trigger, and a marker for a
service the config doesn't manage is reported as a warning. A marker directory
that can't be read fails the plan rather than reading as owing nothing. Zap
gives <code>/var/lib/zap</code> and <code>pending/</code> mode <code>755</code> and each marker <code>644</code>, whatever
the umask. The service's change clears its marker whether or not the service was
running: a stopped service owes nothing, since it starts on the new state.</p><p>Zap keeps its state in <code>/var/lib/zap</code>, and refuses the declarations that would
manage it. A structural error is any resource whose path is at or under it as
written (<code>.</code> and <code>..</code> taken as written), a home-rooted path with a <code>..</code> <code>link</code> whose target is <code>/var/lib/zap</code>, under it, or a directory
above it (<code>/</code>, <code>/var</code>, <code>/var/lib</code> <code>link</code> placed at one of those directories above it (which it would replace),
and a <code>deploy.path</code> there. A path or link target that reaches it only once a
reference or <code>~</code> resolves holds the resource in detection and is refused by the
wetrun. What isn't a declared path isn't checked: the commands a <code>script</code> <code>pipeline</code>, <code>installer</code>, or <code>build</code> runs can write anywhere, and a symbolic
link already on the target that leads into <code>/var/lib/zap</code> is followed like any
other directory link.</p><p>The record is written first, so the guarantee is at-least-once. A run that fails
after the marker but before any source changed fires one reload or restart it
didn't strictly need. It never drops one it did.</p><p>A held service, whether detection can't read it or it is held behind another,
gets no marker, so each source whose change would trigger it is held too, with
the reason "would restart (or reload) the service, which is held". Running the
source alone would owe a restart nothing records. The next plan that can run the
service plans both.</p><h2><code>database</code></h2><p>A <strong>PostgreSQL</strong> database and its owning role. Zap creates the role and database
idempotently, sets the database's owner back to the role when it has drifted, and manages the declared <code>pg_hba.conf</code> auth rules.
It never restarts PostgreSQL, so the target needs no <code>service_manager</code> for it.</p><!><ul><li><code>engine</code> (required): <code>'postgresql'</code>.</li><li><code>database_name</code> (required): the database to create.</li><li><code>username</code> (required): the role to create, which owns the database.</li><li><code>auth</code> (optional): the <code>pg_hba.conf</code> <a>Database auth</a>.</li></ul><p>Both names, and each <code>auth.hosts</code> entry, are written into a <code>pg_hba.conf</code> line
as they are, so none may hold whitespace, <code>#</code>, <code>"</code>, <code>,</code>, or a control character. A name doesn't begin
with <code>+</code>, <code>@</code>, <code>/</code>, or <code>-</code>, a database isn't named with a word <code>pg_hba.conf</code> <code>all</code>, <code>sameuser</code>, <code>samerole</code>, <code>samegroup</code> <code>replication</code>), and a role isn't named <code>all</code>. The rule holds for the value a
reference resolves to as well: one that breaks it holds the resource.</p><p> <code>username: zap.env('USER')</code>. A shell-style <code>username: '$USER'</code> would never resolve.</p><h3>Database auth</h3><ul><li><code>hosts</code> (required in <code>auth</code>): the client addresses a rule admits, each an IP
address with its prefix length (<code>'127.0.0.1/32'</code>, <code>'::1/128'</code>), at least one.
A keyword (<code>all</code>, <code>samehost</code>, <code>samenet</code>) or a host name is refused, as written
and as a reference resolves. A <code>database</code> with no <code>auth</code> writes no rule.</li><li><code>method</code> (optional): the <code>pg_hba</code> <code>'scram-sha-256'</code>). A rule Zap writes is a plain TCP <code>host</code> line with no
options, so a method that can't work on one is refused: <code>'trust'</code>, since a
trusted TCP rule lets any account on the machine, any service among them,
connect as the role with no credential; <code>'peer'</code>, which PostgreSQL accepts
only on a Unix-socket (<code>local</code>) line, the route a database with no <code>auth</code> <code>'cert'</code>, accepted only on a <code>hostssl</code> line; <code>'ldap'</code> <code>'radius'</code>, which need options Zap doesn't write; and <code>'sspi'</code> and <code>'bsd'</code>,
which PostgreSQL doesn't build on Linux.</li></ul><p>With no <code>auth</code>, the role is reached the way the stock <code>pg_hba.conf</code> allows a
local account: over the Unix socket, by the OS account of the same name
(<code>local all all peer</code> on Debian, and on Alpine once <code>alpine_postgres_setup</code> has
initialized the cluster). A service running as that account
connects with <code>postgres://&lt;role>@/&lt;database>?host=/run/postgresql</code> and needs no
password.</p><p>Each rule is a <code>host</code> line in the <code>pg_hba.conf</code> the server reports. A missing
rule is inserted once, above the first <code>host</code>-type record (indented ones
included), or appended when the file has none, so it takes precedence over the
rules already there. Detection only asks whether each rule's line is present,
anywhere in the file: the rest of the file isn't judged. A rule already there
below a broader one that matches first (a <code>host all all 0.0.0.0/0 trust</code> <code>trust</code> line, a duplicate, or any other rule of the file's own is neither
reported nor removed. Review a <code>pg_hba.conf</code> Zap didn't write. The rewrite runs as the <code>postgres</code> <code>pg_hba.conf</code> owned by anyone else is left alone and the step fails saying so.
The file is replaced by rename, keeping its group and mode; if the rewritten
copy isn't the original plus that one line, Zap leaves the file alone and the
step fails. A rule Zap added is put in force by reloading the server's
configuration (<code>SELECT pg_reload_conf()</code>, as <code>postgres</code>); a rule already there
reloads nothing. Before the reload the step reads <code>pg_hba_file_rules</code> <code>error</code> <code>pg_conf_load_time()</code> <code>postgresql.conf</code> the server can't parse keeps that time from moving, so the
step fails then too, saying so. A reload the server doesn't confirm, a file it
can't parse, or a load time that doesn't move fails the step with the rule in
the file, and the next run's plan reads it present and reloads nothing: fix the
file the server can't parse, then reload by hand
(<code>sudo -u postgres psql -c 'SELECT pg_reload_conf()'</code>) once the server can. Zap
reads only that one file: a rule
inside an <code>include</code>d file isn't seen, and an <code>include</code> above the first <code>host</code> </p><h2><code>swap</code></h2><p>A swap file, recorded in <code>/etc/fstab</code>.</p><!><ul><li><code>size</code> (required): the swap size, such as <code>'2G'</code>, used when the file is
created. It is not compared afterwards: resizing means removing the file by
hand first.</li><li><code>path</code> (optional): the swap file path (default <code>/swapfile</code>): absolute, with
no whitespace, since it is a field of an <code>/etc/fstab</code> <code>~</code>-expanded and takes no reference.</li></ul><p>A swap file that drifted is repaired part by part: an active one isn't allocated,
formatted, or enabled again, and one already in <code>/etc/fstab</code> isn't listed again,
so an active swap file missing from <code>/etc/fstab</code> is only listed. One that isn't
active is allocated again before it is formatted, so a short file a full disk
left behind is made whole.</p><p>Before the file is allocated, formatted, and enabled, as root, its path is
checked: a symbolic link there is refused, since <code>mkswap</code> would format whatever
it points at, and so is any directory on the way to it, up to <code>/</code>, as declared
and as it resolves, that root doesn't own or that a group or other account can
write, where someone else could put a link at the path, or re-point a directory
above it, between the check and the format. The refusal names the path, the
directory, and the reason, and nothing is made.</p><p>Adding the entry rewrites <code>/etc/fstab</code> whole: the table as it reads plus the
entry, installed by rename with the table's mode kept and <code>root</code> as its owner.
A table the connecting user can't read fails the step with nothing written, and
so does one with a POSIX access list (ACL), whose mode can't be kept
(<a><code>file</code></a>); remove the list (<code>setfacl -b /etc/fstab</code>) to let Zap add the
entry. An
edit someone else
makes between the read and the rename is lost, and a symlinked <code>/etc/fstab</code> is
replaced by a regular file.</p><h2><code>firewall</code></h2><p>Firewall configuration: default incoming and outgoing policies plus a list of
allow rules. There are two backends, <strong>ufw</strong> (Debian/Ubuntu) and <strong>nftables</strong> </p><p>Allow rules are <strong>additive</strong>. Zap asserts that each declared rule is present and
that the default policies match. A rule added out of band is neither detected
nor removed.</p><!><ul><li><code>backend</code> (required): <code>'ufw'</code> or <code>'nftables'</code>.</li><li><code>allow</code> (required): the allow rules. See <a>Allow rules</a>.</li><li><code>default_incoming</code> (optional): the default incoming policy, <code>'allow'</code> <code>'deny'</code>, or <code>'reject'</code> (default <code>'deny'</code>).</li><li><code>default_outgoing</code> (optional): the default outgoing policy, same values
(default <code>'allow'</code>).</li></ul><h3>Allow rules</h3><p>Each entry in <code>allow</code> <code>'OpenSSH'</code>, which takes no reference and can't begin with <code>-</code>), a port and
protocol object, or a port range object.</p><p>A port:</p><ul><li><code>port</code> (required): the port number, 1 to 65535.</li><li><code>proto</code> (optional): <code>'tcp'</code> (default), <code>'udp'</code>, or <code>'any'</code>.</li></ul><p>A port range, such as a media relay's <code></code>:</p><ul><li><code>port_range</code> (required): <code>[from, to]</code>, both included, <code>from</code> below <code>to</code>.</li><li><code>proto</code> (required): <code>'tcp'</code> or <code>'udp'</code> <code>'any'</code> is rejected when the config is read.</li></ul><p>Under <code>ufw</code> Zap runs <code>ufw allow &lt;from>:&lt;to>/&lt;proto></code>; under <code>nftables</code> <code>&lt;proto> dport &lt;from>-&lt;to> accept</code>.</p><h3>Backends</h3><p><strong><code>ufw</code></strong> applies <code>ufw default …</code> policies and a <code>ufw allow</code> <code>ufw --force enable</code>. Named application profiles (<code>'OpenSSH'</code>, <code>'Nginx Full'</code>)
and port rules both work.</p><p><strong><code>nftables</code></strong> installs a single declarative <code>inet filter</code> <code>/etc/nftables.nft</code> (whole, mode <code>600</code>) and loads it with <code>nft -f</code>.</p><ul><li>The ruleset accepts established connections and loopback before the
default-drop policy, so applying it never severs the live SSH session.</li><li>It is scoped to its own table. It does not <code>flush ruleset</code>, so other tables
such as fail2ban's are untouched.</li><li>nftables has <strong>no application profiles</strong>. Use port rules only; a named profile
is a config error.</li><li>Boot persistence is the separate nftables service. Declare a <code>service</code> <code>service: 'nftables'</code>, <code>enabled: true</code>) alongside the firewall,
which loads the same <code>/etc/nftables.nft</code> <strong>required</strong> <code>service: 'nftables'</code> in the same config, because a firewall that silently
vanishes on reboot is a security regression. The <code>alpine_web_firewall</code> recipe
bundles both.</li></ul><p>For both backends, a status probe that <strong>fails</strong> (exits nonzero), or an inactive
ufw, detects as <code>absent</code> <a>detection.md</a>.</p><h2><code>verify</code></h2><p>Assertions checked at detection and again on a wetrun. A <code>verify</code> resource
executes nothing of its own. It checks that conditions hold and, if any
assertion fails, becomes a pending change; on a wetrun its assertions run again at its place in the dependency
order, and one still failing <strong>fails the run there</strong>: changes ordered before it
have already run, and the rest are skipped.
Use it as a guard rail, ordered with <code>depends_on</code> ("this token file must exist
before we proceed"). Like every resource, it is checked
again on every pass.</p><!><ul><li><code>assertions</code> (required): the assertions to check. All must pass.</li></ul><h3>Assertions</h3><p>Each assertion is discriminated on <code>type</code>.</p><p><strong><code>path_exists</code></strong>: assert a path exists, optionally with a required type, mode,
owner, or non-emptiness.</p><ul><li><code>type</code> (required): <code>'path_exists'</code>.</li><li><code>path</code> (required): the absolute path to check, as written: it takes no
reference, and a <code>~</code> or relative path is rejected.</li><li><code>file_type</code> (optional): the required type, <code>'file'</code> or <code>'directory'</code>.</li><li><code>mode</code> (optional): the required octal mode; <code>0644</code> and <code>644</code> are the same.</li><li><code>owner</code> (optional): the required owner, as a user name and not a numeric uid.
A link at <code>path</code> is followed: the type, mode and owner are its target's.</li><li><code>not_empty</code> (optional): whether the path's size must be above zero
(<code>test -s</code>, default false). A directory's size depends on its filesystem, so
this doesn't reliably check that a directory has entries.</li></ul><p><strong><code>command</code></strong>: assert a command exits 0, optionally with a substring in its
stdout.</p><ul><li><code>type</code> (required): <code>'command'</code>.</li><li><code>run</code> (required): the command to run.</li><li><code>expect</code> (optional): a substring that must appear in stdout.</li></ul><h2><code>pipeline</code></h2><p>An ordered, imperative workflow of steps run <strong>sequentially</strong> in declared order.
Reach for it when a procedure really is multi-step and doesn't map onto a single
declarative resource.</p><p>A pipeline has no state to converge to. So it runs on <strong>every</strong> <code>zap status</code> always reads it absent.</p><!><ul><li><code>steps</code> (required): the pipeline steps. See <a>Steps</a>.</li></ul><h3>Steps</h3><ul><li><code>id</code> (required): an id for the step, unique within the pipeline. Two steps
with one id are <strong>rejected by the structural gate</strong>.</li><li><code>run</code> (required): the command this step runs.</li><li><code>name</code> (optional): a display name for the step. A plan lists each step by its <code>id</code>, then its <code>name</code>, above the steps' <code>run</code> commands.</li></ul><p>Steps run in declared order. Concurrent execution and dependencies between steps
aren't supported, so a pipeline-level <code>env</code>, a <code>max_concurrency</code> above 1, or a
step's <code>cwd</code>, <code>env</code>, or <code>depends_on</code> is <strong>rejected by the structural gate</strong> and
not silently ignored; the TypeScript types admit none of them (<code>max_concurrency</code> <code>1</code>). Order steps by position, and inline any per-step environment or working
directory into the step's <code>run</code> (<code>cd … &amp;&amp; FOO=bar cmd</code>).</p><h2><code>build</code></h2><p> <strong>content-addressed and provenance-pinned</strong>: Zap records which exact source
produced the installed artifact, so a moved upstream is detected as drift and
not silently accepted. It is unrelated to <code>deploy.build</code> <code>zap deploy</code> runs before packaging (<a>deploy.md</a>).</p><!><h3>Fields</h3><ul><li><code>source</code> (required): where the source comes from and how its integrity is
verified. See <a><code>source</code></a>.</li><li><code>run</code> (required): the build command, run in the extracted source directory,
such as <code>zig build -p $HOME/.local</code>. It runs as the connecting user,
unprivileged, so an <code>output</code> under a root-owned directory needs the command's
own <code>sudo</code>.</li><li><code>output</code> (required): a path that exists if and only if the build is installed.
It is the detection probe.</li><li><code>cwd</code> (optional): the working directory for <code>run</code>, taken as written (no
reference, no <code>~</code> expansion): an absolute path, or a path relative to the
extracted source directory, which is the default.</li><li><code>env</code> (optional): extra environment for the whole of <code>run</code>, on a remote
target as on a local one. Values resolve references and can hold any byte but U+FDD0, U+FDD1, and
NUL, so <code>env</code> is how a build takes a secret. A name can't begin with <code>__zap_</code>.</li></ul><p>The build toolchain itself (zig, GTK dev packages, and so on) is <strong>not</strong> this
resource's job. Declare it with sibling <code>package</code> or <code>installer</code> resources and
order with <code>depends_on</code>.</p><h3><code>source</code></h3><p>The source is a remote archive:</p><ul><li><code>type</code> (required): <code>'remote'</code>.</li><li><code>url</code> (required): the fetch location (<a>URLs</a> <a>lock.md</a>.</li><li><code>extract</code> (optional): how the archive is unpacked. <code></code> <code></code>. <code>strip_components</code> lives
inside the tar form (beside <code>none</code> it is rejected), and strips leading path
components: <code>1</code> flattens a tarball's single top directory.</li><li><code>auth</code> (optional): a bearer credential for a private byte host, resolved at
the IO boundary and never hashed.</li><li><code>verify</code> <a>Verification</a>.</li><li><code>blake3</code> (optional): a vendored source pin. Present, the source pins itself;
absent, it tracks through <code>zap.lock</code>, where <code>zap update &lt;id></code> advances it; a
tracked source with no lock entry, or with an entry gone stale (the declaration
changed since it was minted), holds the build (<code>undetermined</code> <a>lock.md</a>.</li></ul><h3>Verification</h3><p>When <code>source.verify</code> is set, the fetched archive is verified <strong>before</strong> it is
cached or pinned, so a tampered fetch can never become a build. The supported
scheme is minisign:</p><ul><li><code>scheme</code> (required): <code>'minisign'</code>.</li><li><code>public_key</code> (required): the pinned minisign public key, the 56 base64
characters beginning <code>RW</code> on the key line of a <code>.pub</code> file. Any other shape
fails at config eval.</li><li><code>signature_url</code> (optional): an explicit signature URL, which may carry a
reference. It defaults to the source URL with <code>.minisig</code> appended to its
path, before any query or fragment. The source's <code>auth</code> goes
with the signature request only when the signature URL has the source's
origin (scheme, host, and port); a signature on another origin is fetched
without it.</li></ul><p>Verification shells out to the <code>minisign</code> binary: the one <code>ZAP_MINISIGN</code> names,
an absolute path, else the first in an absolute directory on <code>PATH</code> <code>minisign</code> inside a <code>node_modules</code> directory (an npm script's <code>PATH</code> <code>node_modules/.bin</code>, which any installed package can fill), and one where the
binary, or any directory from where it resolves up to <code>/</code> (and the same for the
directory it was found in and for each link on the way), is writable by a group
or others, or owned by an account other than root and you. Once those
directories are trusted, only root or you could swap the binary between the
check and the run. A refusal or a failed verification names the binary's path. Zap adds no crypto dependency of
its own and uses the upstream's trust mechanism.</p><p>A good signature says the key's holder signed these bytes, not that they are
the version the URL names: any archive the same key signed verifies, an older
release included. The pin is what fixes the version, and a tracked pin is
minted from whatever verified archive the URL served at that fetch, so read the
pin change in the lock diff as you would a version bump.</p><p>It runs once, at the fetch on a cache miss. A cache hit hashes the bytes against
the pin again. Bytes that hash to the pin are the pinned bytes, however they
reached the cache: a tracked pin is only ever minted from a verified fetch, and
a vendored pin is your own statement of exactly which bytes to trust.</p><h3>Detection</h3><p>After a successful build Zap writes a provenance sidecar, <code>&lt;output>.zap-build</code>:
a blake3 over the source pin and the build's <code>extract</code>, <code>run</code>, <code>cwd</code>, and <code>env</code> <a>detection.md</a>).</p><h2>See also</h2><ul><li><a>concepts.md</a>: the model and the verdicts.</li><li><a>configs.md</a>: writing a config; ordering, triggers, the gates.</li><li><a>detection.md</a>: how each resource type's current state is
read.</li><li><a>lock.md</a>: pins, <code>zap.lock</code>, and the sentinel and sidecar files.</li><li><a>env.md</a>: references, the env file, secrets.</li><li><a>deploy.md</a>: the <code>zap deploy</code> release mechanism.</li><li><a>recipes.md</a>: the shipped config fragments.</li></ul>`,1);function m(i,m){l(m,!0);let oe=f(`resources`);s(`zhuu8u`,ee=>{e(()=>{te.title=`Resources — zap`})}),d(i,{get tome(){return oe},children:(e,te)=>{ie(e,{children:(e,te)=>{var i=ae(),o=n(ee(i));p(o,{lang:`ts`,dangerous_raw_html:`<span class="token_special_keyword">export</span> <span class="token_special_keyword">default</span> <span class="token_punctuation">(</span>zap<span class="token_punctuation">)</span> <span class="token_operator">=></span> <span class="token_punctuation">{</span>
	zap<span class="token_punctuation">.</span><span class="token_function">target</span><span class="token_punctuation">({</span>local<span class="token_operator">:</span> <span class="token_boolean">true</span><span class="token_punctuation">});</span>
	zap<span class="token_punctuation">.</span><span class="token_function">pkg</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'ripgrep'</span><span class="token_punctuation">,</span> <span class="token_special_keyword">from</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>apt<span class="token_operator">:</span> <span class="token_string">'ripgrep'</span><span class="token_punctuation">}});</span>
	zap<span class="token_punctuation">.</span><span class="token_function">build</span><span class="token_punctuation">({</span>
		id<span class="token_operator">:</span> <span class="token_string">'ghostty'</span><span class="token_punctuation">,</span>
		source<span class="token_operator">:</span> <span class="token_punctuation">{</span>type<span class="token_operator">:</span> <span class="token_string">'remote'</span><span class="token_punctuation">,</span> url<span class="token_operator">:</span> <span class="token_string">'https://example.com/ghostty.tar.gz'</span><span class="token_punctuation">,</span> extract<span class="token_operator">:</span> <span class="token_punctuation">{</span>type<span class="token_operator">:</span> <span class="token_string">'tar.gz'</span><span class="token_punctuation">,</span> strip_components<span class="token_operator">:</span> <span class="token_number">1</span><span class="token_punctuation">}},</span>
		run<span class="token_operator">:</span> <span class="token_string">'zig build -p $HOME/.local -Doptimize=ReleaseFast'</span><span class="token_punctuation">,</span>
		output<span class="token_operator">:</span> <span class="token_string">'$HOME/.local/bin/ghostty'</span><span class="token_punctuation">,</span>
	<span class="token_punctuation">});</span>
<span class="token_punctuation">};</span>`});var s=n(o);a(s,`id`,`resource-types`);var l=n(s,2),ie=n(t(l),5);c(),r(l);var d=n(l);a(d,`id`,`one-resource-per-thing`);var f=n(d,3),m=n(t(f),16);m.nodeValue=` are dropped and
`;var oe=n(m,6);oe.nodeValue=` and
`,c(8),r(f);var se=n(f);a(se,`id`,`urls`);var ce=n(se),le=n(t(ce),4);le.nodeValue=`
(a credential goes in `;var ue=n(le,10);ue.nodeValue=` source's and its signature's, an
`,c(18),r(ce);var de=n(ce);a(de,`id`,`account-names`);var fe=n(de),pe=n(t(fe),7);pe.nodeValue=` field take an account
`,c(6),r(fe);var h=n(fe),me=n(t(h),8);me.nodeValue=`. That is the
`;var he=n(me,10);he.nodeValue=`
paths, where a stray character would break out of the form.`,r(h);var ge=n(h);a(ge,`id`,`package`);var g=n(ge),_e=n(t(g),2);_e.nodeValue=`
(Debian/Ubuntu) or `,c(12),r(g);var ve=n(g);p(ve,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">pkg</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'ripgrep'</span><span class="token_punctuation">,</span> <span class="token_special_keyword">from</span><span class="token_operator">:</span> <span class="token_punctuation">{</span>apt<span class="token_operator">:</span> <span class="token_string">'ripgrep'</span><span class="token_punctuation">}});</span>`});var _=n(ve),v=t(_),ye=n(t(v));ye.nodeValue=` (required): a map from package manager to package name, such as
`;var be=n(ye);be.textContent=`{apt: 'ripgrep'}`;var xe=n(be,4);a(xe,`href`,`#package-names`),c(),r(v);var Se=n(v),Ce=n(t(Se));Ce.nodeValue=` (optional): a custom check, either a path (tested for existence) or a
command (exit 0). It defaults to the manager's own query. A check beginning
`,c(12),r(Se),r(_);var we=n(_,2);a(we,`id`,`package-names`);var y=n(we,4),Te=t(y),Ee=n(t(Te),6);Ee.nodeValue=` and
`,c(8),r(Te),c(),r(y);var b=n(y),De=n(t(b),8);De.nodeValue=`
installs it but never reads installed, so write the name without it.`,r(b);var Oe=n(b);a(Oe,`id`,`apt_repo`);var ke=n(Oe,2);p(ke,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">apt_repo</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'pgdg'</span><span class="token_punctuation">,</span>
	key_url<span class="token_operator">:</span> <span class="token_string">'https://www.postgresql.org/media/keys/ACCC4CF8.asc'</span><span class="token_punctuation">,</span>
	source<span class="token_operator">:</span> <span class="token_string">'deb https://apt.postgresql.org/pub/repos/apt bookworm-pgdg main'</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var x=n(ke),S=t(x),Ae=n(t(S),2);a(Ae,`href`,`#urls`),c(),r(S);var C=n(S),je=n(t(C),3);je.nodeValue=`
(`;var Me=n(je);c(),r(C);var w=n(C,2),Ne=n(t(w));Ne.nodeValue=` (optional): where the key is stored. It defaults to
`,c(2),r(w);var Pe=n(w),Fe=n(t(Pe),3);Fe.nodeValue=` file path. It defaults to
`,c(4),r(Pe),r(x);var T=n(x,2),Ie=n(t(T),3);Ie.nodeValue=` sourced, so it can
reference the distro's variables for portability. For example,
`;var Le=n(Ie,8);Le.nodeValue=` is written into that line, so the shell reads it too.
`;var Re=n(Le,6);Re.nodeValue=` the same
way, so a templated line still converges. Because the shell reads the line,
`,c(2),r(T);var ze=n(T,2);p(ze,{lang:null,content:`content hash mismatch for https://www.postgresql.org/media/keys/ACCC4CF8.asc: declared <pin>, fetched <blake3 of what was served>`});var E=n(ze),Be=n(t(E),8);Be.nodeValue=` mints its pin, and a wetrun records it in
`,c(4),r(E);var Ve=n(E);a(Ve,`id`,`script`);var He=n(Ve,2);p(He,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">script</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'enable-lingering'</span><span class="token_punctuation">,</span>
	check<span class="token_operator">:</span> <span class="token_string">'loginctl show-user $USER | grep -q Linger=yes'</span><span class="token_punctuation">,</span>
	run<span class="token_operator">:</span> <span class="token_string">'sudo loginctl enable-linger $USER'</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var D=n(He),Ue=n(t(D),3),We=n(t(Ue),9);We.nodeValue=` in it, or a secret. A name can't begin with
`,c(2),r(Ue),r(D);var Ge=n(D,3);p(Ge,{lang:null,content:`  [+] migrate  (script)
      cwd: /srv/app
      env: DATABASE_URL={env:DATABASE_URL}
      env: MODE=prod
      check: test -f .migrated
      > ./migrate.sh`});var O=n(Ge),Ke=n(t(O),8);Ke.nodeValue=`
that can't enter it fails the change with nothing run. A `,c(4),r(O);var qe=n(O);a(qe,`id`,`installer`);var Je=n(qe,2);p(Je,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">installer</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'rustup'</span><span class="token_punctuation">,</span>
	url<span class="token_operator">:</span> <span class="token_string">'https://sh.rustup.rs'</span><span class="token_punctuation">,</span>
	check<span class="token_operator">:</span> <span class="token_string">'~/.cargo/bin/rustup'</span><span class="token_punctuation">,</span>
	shell<span class="token_operator">:</span> <span class="token_string">'sh -s -- -y'</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var k=n(Je),A=t(k),Ye=n(t(A),4);a(Ye,`href`,`#urls`),c(3),r(A);var Xe=n(A,2),Ze=n(t(Xe),3);Ze.nodeValue=`). It is
one line, shown in the step as written and read by the target's shell like a
`,c(6),r(Xe),r(k);var j=n(k),Qe=n(t(j),4);Qe.nodeValue=` with
`,c(2),r(j);var $e=n(j);a($e,`id`,`user`);var M=n($e),et=t(M);et.nodeValue=`A Unix user account. Zap creates the account if it doesn't exist, with
`,c(4),r(M);var N=n(M),tt=n(t(N),4);tt.nodeValue=` and
`,c(2),r(N);var P=n(N),F=n(t(P)),nt=n(t(F),8);nt.nodeValue=` or
`;var rt=n(nt,3);p(rt,{lang:null,content:"deploy's home in /etc/passwd is /srv/deploy, not /home/deploy: zap manages a user's home as /home/<name>, so its `home_mode` and `ssh_keys` would miss the account's own"}),c(),r(F);var it=n(F),I=n(t(it),5),at=t(I),ot=n(t(at),2);ot.nodeValue=`:
`,c(4),r(at),c(4),r(I);var st=n(I);p(st,{lang:null,content:`/home/deploy is owned by uid 1002 (deploy's uid is 1001); chown it to deploy, or remove it: zap manages a user's home as the directory /home/deploy, the user's own or root's`}),c(),r(it),r(P);var ct=n(P);p(ct,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">user</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'deploy'</span><span class="token_punctuation">,</span>
	username<span class="token_operator">:</span> <span class="token_string">'deploy'</span><span class="token_punctuation">,</span>
	shell<span class="token_operator">:</span> <span class="token_string">'/bin/bash'</span><span class="token_punctuation">,</span>
	ssh_keys<span class="token_operator">:</span> <span class="token_punctuation">{</span>copy_from<span class="token_operator">:</span> <span class="token_string">'root'</span><span class="token_punctuation">},</span>
	sudo<span class="token_operator">:</span> <span class="token_string">'nopasswd'</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var L=n(ct),R=t(L),lt=n(t(R),2);a(lt,`href`,`#account-names`);var ut=n(lt);ut.nodeValue=`.
`,c(2),r(R);var z=n(R,3),dt=n(t(z),3);dt.nodeValue=`, as either
`;var ft=n(dt);ft.textContent=`{copy_from: '<user>'}`;var pt=n(ft,2);pt.textContent=`{keys: ['ssh-ed25519 …', …]}`;var mt=n(pt,4);a(mt,`href`,`#ssh-keys`),c(),r(z);var B=n(z),ht=n(t(B),2);a(ht,`href`,`#sudo`),c(),r(B);var gt=n(B),_t=n(t(gt));_t.nodeValue=` (optional): supplementary groups the user must belong to, such as
`,c(6),r(gt),r(L);var vt=n(L);a(vt,`id`,`ssh-keys`);var V=n(vt,5),yt=n(t(V),4);yt.nodeValue=` password field to
`,c(6),r(V);var bt=n(V,2);a(bt,`id`,`sudo`);var H=n(bt),xt=n(t(H)),St=t(xt);St.textContent=`{mode: 'nopasswd' | 'password', commands: ['<sudoers spec>', …]}`,c(3),r(xt),c(2),r(H);var Ct=n(H,2);a(Ct,`id`,`directory`);var wt=n(Ct,2);p(wt,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">directory</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'app-dir'</span><span class="token_punctuation">,</span> path<span class="token_operator">:</span> <span class="token_string">'/opt/app'</span><span class="token_punctuation">,</span> mode<span class="token_operator">:</span> <span class="token_string">'755'</span><span class="token_punctuation">});</span>`});var U=n(wt,2),Tt=n(t(U),6);Tt.nodeValue=`,
`,c(4),r(U);var W=n(U),Et=n(t(W),3);a(Et,`href`,`#link`),c(),r(W);var Dt=n(W);a(Dt,`id`,`file`);var G=n(Dt),Ot=n(t(G),8);Ot.nodeValue=`, or
`,c(2),r(G);var K=n(G),kt=t(K);kt.nodeValue=`The file's parent directory is created automatically if missing, like
`;var At=n(kt,2);At.nodeValue=`: each directory made takes the owner and group of the nearest one
that was already there (the writer's, below a directory anyone may write, as in
`;var jt=n(At);a(jt,`href`,`#directory`),c(5),r(K);var q=n(K),Mt=n(t(q),9);a(Mt,`href`,`#link`),c(),r(q);var J=n(q),Nt=t(J);Nt.nodeValue=`A mode, owner, or group the file leaves unset is kept: a rewrite gives the new
content the owner and group of the file it replaces, and its mode without any
set-id or sticky bit. A new file takes its directory's owner and group, and mode
`,c(8),r(J);var Y=n(J),Pt=t(Y);Pt.nodeValue=`A mode is never kept from a file with an extended POSIX access list (ACL): its
mode bits show the list's mask rather than its group's, and the rewrite carries
no list, so a kept mode would hand the group what the list gave one account. A
`,c(18),r(Y);var X=n(Y),Ft=n(t(X),9);c(),r(X);var It=n(X);p(It,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">file</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'motd'</span><span class="token_punctuation">,</span>
	path<span class="token_operator">:</span> <span class="token_string">'/etc/motd'</span><span class="token_punctuation">,</span>
	content<span class="token_operator">:</span> <span class="token_punctuation">{</span>type<span class="token_operator">:</span> <span class="token_string">'inline'</span><span class="token_punctuation">,</span> content<span class="token_operator">:</span> <span class="token_string">'Managed by zap.\\n'</span><span class="token_punctuation">},</span>
	mode<span class="token_operator">:</span> <span class="token_string">'644'</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var Z=n(It),Q=n(t(Z)),Lt=n(t(Q),2);a(Lt,`href`,`#content`),c(),r(Q);var Rt=n(Q,2),zt=n(t(Rt));zt.nodeValue=` (optional): the owner, as a user name and not a numeric uid. See
`;var Bt=n(zt);a(Bt,`href`,`#account-names`),c(),r(Rt);var Vt=n(Rt,2),Ht=n(t(Vt),4);a(Ht,`href`,`#service`),c(),r(Vt);var Ut=n(Vt),Wt=n(t(Ut));Wt.nodeValue=` (optional): a command that must exit 0 after the write, such as
`;var Gt=n(Wt,6);Gt.nodeValue=`). See
`;var Kt=n(Gt);a(Kt,`href`,`#validated-writes`),c(),r(Ut),r(Z);var qt=n(Z);a(qt,`id`,`validated-writes`);var Jt=n(qt,2),Yt=t(Jt);Yt.nodeValue=`Checking in place is what lets it cover a file some larger config includes:
`,c(2),r(Jt);var Xt=n(Jt);p(Xt,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">file</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'nginx-config'</span><span class="token_punctuation">,</span>
	path<span class="token_operator">:</span> <span class="token_string">'/etc/nginx/sites-available/example.com'</span><span class="token_punctuation">,</span>
	content<span class="token_operator">:</span> <span class="token_punctuation">{</span>type<span class="token_operator">:</span> <span class="token_string">'inline'</span><span class="token_punctuation">,</span> content<span class="token_operator">:</span> site<span class="token_punctuation">},</span>
	validate<span class="token_operator">:</span> <span class="token_constant">NGINX_VALIDATE</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var Zt=n(Xt,3),Qt=n(t(Zt));a(Qt,`href`,`#verify`);var $t=n(Qt);$t.nodeValue=`
running the same command closes. It is checked again on every plan. A config the
running service couldn't reload onto then shows up as a pending change and does
not read as converged, and `,c(2),r(Zt);var en=n(Zt);p(en,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">verify</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'nginx-config-valid'</span><span class="token_punctuation">,</span>
	<span class="token_operator">...</span><span class="token_function">nginx_config_verify</span><span class="token_punctuation">(),</span> <span class="token_comment">// {assertions: [{type: 'command', run: NGINX_VALIDATE}]}</span>
	depends_on<span class="token_operator">:</span> <span class="token_punctuation">[</span><span class="token_string">'nginx-service'</span><span class="token_punctuation">],</span>
<span class="token_punctuation">});</span>`});var tn=n(en,2);a(tn,`id`,`content`);var nn=n(tn,4),rn=n(t(nn),2);rn.textContent=`{{key}}`,c(),r(nn);var an=n(nn),on=n(t(an)),sn=n(t(on),2);sn.textContent=`{{key}}`;var cn=n(sn,2);cn.textContent=`{{ .Values.port }}`,c(),r(on);var ln=n(on),un=n(t(ln),2);un.textContent=`{{key}}`;var dn=n(un);dn.nodeValue=`, after a
reference in a string value resolves. A value that isn't a string is
substituted as its compact JSON text and takes no reference at any depth; pass
the value as a string var of its own. A reference can't stand for the whole
`,c(6),r(ln),c(),r(an);var fn=n(an),pn=n(t(fn));pn.textContent=`{{name}}`;var mn=n(pn,4);mn.textContent=`{{…}}`;var hn=n(mn,2);hn.textContent=`{{name}}`,c(),r(fn);var gn=n(fn,2),_n=n(t(gn),3);_n.textContent=`}`;var vn=n(_n);vn.nodeValue=`
in an nginx `;var yn=n(vn);yn.textContent=`server_name {{domain}}`,c(),r(gn);var bn=n(gn,2);p(bn,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">file</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'nginx-site'</span><span class="token_punctuation">,</span>
	path<span class="token_operator">:</span> <span class="token_string">'/etc/nginx/sites-available/app'</span><span class="token_punctuation">,</span>
	content<span class="token_operator">:</span> <span class="token_punctuation">{</span>
		type<span class="token_operator">:</span> <span class="token_string">'template'</span><span class="token_punctuation">,</span>
		template<span class="token_operator">:</span> site<span class="token_punctuation">,</span>
		vars<span class="token_operator">:</span> <span class="token_punctuation">{</span>domain<span class="token_operator">:</span> zap<span class="token_punctuation">.</span><span class="token_function">env</span><span class="token_punctuation">(</span><span class="token_string">'DEPLOY_DOMAIN'</span><span class="token_punctuation">),</span> port<span class="token_operator">:</span> <span class="token_number">4040</span><span class="token_punctuation">},</span>
		kinds<span class="token_operator">:</span> <span class="token_punctuation">{</span>domain<span class="token_operator">:</span> <span class="token_string">'hostname'</span><span class="token_punctuation">,</span> port<span class="token_operator">:</span> <span class="token_string">'port'</span><span class="token_punctuation">},</span>
	<span class="token_punctuation">},</span>
<span class="token_punctuation">});</span>`});var xn=n(bn),Sn=n(t(xn));c(),r(xn);var Cn=n(xn,4),wn=n(t(Cn),2);a(wn,`href`,`#build`),c(),r(Cn);var Tn=n(Cn),En=n(t(Tn)),Dn=n(t(En),2);a(Dn,`href`,`#urls`);var On=n(Dn);On.nodeValue=`). It may carry a
reference, resolved when Zap fetches; how the lock addresses it is in
`;var kn=n(On);c(),r(En);var An=n(En),jn=n(t(An),2);jn.textContent=`{type: 'none'}`;var Mn=n(jn,2);Mn.textContent=`{type: 'tar.xz' | 'tar.gz', strip_components?: N}`,c(7),r(An);var Nn=n(An),Pn=n(t(Nn),2);a(Pn,`href`,`#remote-auth`),c(),r(Nn);var Fn=n(Nn),In=n(t(Fn),3);In.nodeValue=`. See
`;var Ln=n(In);c(),r(Fn),r(Tn);var Rn=n(Tn),zn=n(t(Rn),3);zn.nodeValue=` sentinel;
detection never fetches. See
`;var Bn=n(zn);c(),r(Rn);var Vn=n(Rn),Hn=n(t(Vn));Hn.nodeValue=` Placement and extraction escalate as needed: a
`;var Un=n(Hn,2);Un.nodeValue=` placement or an archive extract into a root-owned destination (such as
`;var Wn=n(Un,15);a(Wn,`href`,`#file`),c(15),r(Vn);var Gn=n(Vn),Kn=n(t(Gn),6);Kn.nodeValue=` directory of the extracting user's
(root's, when it escalated) beside the destination; killed between the two
renames, it holds the old tree. One is also left, empty, where an account that
can write the parent renamed it. The staging name is 12 bytes longer than the
destination's, so a destination name within 12 bytes of the filesystem's
`,c(2),r(Gn);var qn=n(Gn);a(qn,`id`,`remote-auth`);var Jn=n(qn,2);p(Jn,{lang:`ts`,dangerous_raw_html:`auth<span class="token_operator">:</span> <span class="token_punctuation">{</span>scheme<span class="token_operator">:</span> <span class="token_string">'bearer'</span><span class="token_punctuation">,</span> token<span class="token_operator">:</span> zap<span class="token_punctuation">.</span><span class="token_function">env</span><span class="token_punctuation">(</span><span class="token_string">'API_TOKEN'</span><span class="token_punctuation">)}</span>`});var Yn=n(Jn);a(Yn,`id`,`link`);var Xn=n(Yn,2);p(Xn,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">link</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'vim'</span><span class="token_punctuation">,</span> path<span class="token_operator">:</span> <span class="token_string">'~/.local/bin/vim'</span><span class="token_punctuation">,</span> target<span class="token_operator">:</span> <span class="token_string">'/usr/bin/nvim'</span><span class="token_punctuation">});</span>`});var Zn=n(Xn,3);a(Zn,`id`,`service`);var Qn=n(Zn),$n=n(t(Qn),2);$n.nodeValue=` or
`;var er=n($n,3);a(er,`href`,`#file`);var tr=n(er);tr.nodeValue=`'s
`,c(2),r(Qn);var nr=n(Qn);p(nr,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">service</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'nginx'</span><span class="token_punctuation">,</span> service<span class="token_operator">:</span> <span class="token_string">'nginx'</span><span class="token_punctuation">,</span> running<span class="token_operator">:</span> <span class="token_boolean">true</span><span class="token_punctuation">,</span> reload_on<span class="token_operator">:</span> <span class="token_punctuation">[</span><span class="token_string">'nginx-conf'</span><span class="token_punctuation">]});</span>`});var rr=n(nr),ir=n(t(rr),2),ar=n(t(ir));ar.nodeValue=` (optional): whether it should be running now. Omit it to leave
runtime state unmanaged. On OpenRC, starting a crashed service (its daemon
died while it was marked started) first resets it with
`,c(2),r(ir);var or=n(ir),sr=n(t(or),3);sr.nodeValue=` on systemd,
`,c(2),r(or);var cr=n(or),lr=n(t(cr),3);lr.nodeValue=` on systemd and
`,c(2),r(cr),r(rr);var ur=n(rr),dr=t(ur);dr.nodeValue=`A trigger acts only on a running service. A service that isn't running is left
as it is, and starts on the new state when something starts it, so a unit file
written on a first deploy restarts nothing before its binary is there. A service
converged but for its trigger runs the trigger alone (after systemd's
`;var fr=n(dr,8);fr.nodeValue=`, or a file's
`,c(2),r(ur);var pr=n(ur,3),mr=n(t(pr),2);mr.nodeValue=`) parses. Its services detect as
`,c(8),r(pr);var hr=n(pr);a(hr,`id`,`pending-triggers`);var gr=n(hr,3);p(gr,{lang:null,content:`  [~] nginx-service  (service)
      (pending reload from an earlier apply)
      > sudo systemctl daemon-reload
      > sudo systemctl try-reload-or-restart nginx`});var _r=n(gr,2),vr=n(t(_r),8);vr.nodeValue=`
component, a `;var yr=n(vr,10);yr.nodeValue=`, so no path below the link leads there), a
`;var br=n(yr,8);br.nodeValue=`,
`,c(8),r(_r);var xr=n(_r,3);a(xr,`id`,`database`);var Sr=n(xr,2);p(Sr,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">database</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'app-db'</span><span class="token_punctuation">,</span> engine<span class="token_operator">:</span> <span class="token_string">'postgresql'</span><span class="token_punctuation">,</span> database_name<span class="token_operator">:</span> <span class="token_string">'app'</span><span class="token_punctuation">,</span> username<span class="token_operator">:</span> <span class="token_string">'app'</span><span class="token_punctuation">});</span>`});var Cr=n(Sr),wr=n(t(Cr),3),Tr=n(t(wr),3);Tr.nodeValue=` rules. See
`;var Er=n(Tr);a(Er,`href`,`#database-auth`),c(),r(wr),r(Cr);var Dr=n(Cr),Or=n(t(Dr),20);Or.nodeValue=`
reads as a keyword in that column (`;var kr=n(Or,8);kr.nodeValue=`,
`,c(4),r(Dr);var Ar=n(Dr),jr=t(Ar);jr.nodeValue=`Both identifiers are taken literally and never shell-expanded. They accept
references, resolved on the operator's machine. A dev config that
wants "the role matching the OS user" on every machine declares
`,c(4),r(Ar);var Mr=n(Ar);a(Mr,`id`,`database-auth`);var Nr=n(Mr),Pr=n(t(Nr)),Fr=n(t(Pr),3);Fr.nodeValue=` auth method of those rules (default
`;var Ir=n(Fr,12);Ir.nodeValue=`
already takes; `;var Lr=n(Ir,6);Lr.nodeValue=` and
`,c(6),r(Pr),r(Nr);var Rr=n(Nr,2),zr=n(t(Rr),8);zr.nodeValue=`, say)
reads present, though the earlier line decides those connections, and a
`;var Br=n(zr,6);Br.nodeValue=` account, which must own
the file and be able to write its directory, as a stock install has it; a
`;var Vr=n(Br,8);Vr.nodeValue=`
(PostgreSQL 10 or later; on an older server the step fails), which parses the
file on disk, and fails without reloading if any line of it has an `;var Hr=n(Vr,2);Hr.nodeValue=`. The
reload is only a signal, so after it the step waits, up to 30 seconds, for
`;var Ur=n(Hr,2);Ur.nodeValue=` to move, read from a new connection each second; once it
moves, every new connection, a dependent's included, sees the rule. A
`;var Wr=n(Ur,10);Wr.nodeValue=`
line still orders ahead of Zap's rule.`,r(Rr);var Gr=n(Rr);a(Gr,`id`,`swap`);var Kr=n(Gr,2);p(Kr,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">swap</span><span class="token_punctuation">({</span>id<span class="token_operator">:</span> <span class="token_string">'swap'</span><span class="token_punctuation">,</span> size<span class="token_operator">:</span> <span class="token_string">'2G'</span><span class="token_punctuation">});</span>`});var qr=n(Kr),Jr=n(t(qr)),Yr=n(t(Jr),5);Yr.nodeValue=` line. It is not
`,c(2),r(Jr),r(qr);var Xr=n(qr,3),Zr=n(t(Xr),5);a(Zr,`href`,`#file`),c(5),r(Xr);var Qr=n(Xr);a(Qr,`id`,`firewall`);var $r=n(Qr),ei=n(t($r),4);ei.nodeValue=`
(the native backend on Alpine).`,r($r);var ti=n($r,2);p(ti,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">firewall</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'fw'</span><span class="token_punctuation">,</span>
	backend<span class="token_operator">:</span> <span class="token_string">'ufw'</span><span class="token_punctuation">,</span>
	allow<span class="token_operator">:</span> <span class="token_punctuation">[</span><span class="token_string">'OpenSSH'</span><span class="token_punctuation">,</span> <span class="token_punctuation">{</span>port<span class="token_operator">:</span> <span class="token_number">443</span><span class="token_punctuation">,</span> proto<span class="token_operator">:</span> <span class="token_string">'tcp'</span><span class="token_punctuation">}],</span>
<span class="token_punctuation">});</span>`});var ni=n(ti),ri=n(t(ni)),ii=n(t(ri),2);a(ii,`href`,`#allow-rules`),c(),r(ri);var ai=n(ri),oi=n(t(ai),3);oi.nodeValue=`,
`,c(6),r(ai),c(),r(ni);var si=n(ni);a(si,`id`,`allow-rules`);var ci=n(si),li=n(t(ci),2);li.nodeValue=` is a named ufw profile (a string, such as
`,c(4),r(ci);var ui=n(ci,3),di=n(t(ui));di.textContent=`{port_range: [49152, 65535], proto: 'udp'}`,c(),r(ui);var fi=n(ui),pi=n(t(fi)),mi=n(t(pi),5);mi.nodeValue=`. ufw refuses a range for both, so
`,c(2),r(pi),r(fi);var hi=n(fi),gi=n(t(hi),6);gi.nodeValue=` it writes
`,c(2),r(hi);var _i=n(hi);a(_i,`id`,`backends`);var vi=n(_i),yi=n(t(vi),5);yi.nodeValue=` per rule, then
`,c(6),r(vi);var bi=n(vi),xi=n(t(bi),3);xi.nodeValue=` ruleset at
`,c(6),r(bi);var Si=n(bi),Ci=n(t(Si),3),wi=n(t(Ci),2);wi.nodeValue=`
resource (`;var Ti=n(wi,6);Ti.nodeValue=` at boot. This companion service is
`;var Ei=n(Ti,2);Ei.nodeValue=`: the structural gate rejects an nftables firewall with no enabled
`,c(4),r(Ci),r(Si);var Di=n(Si),Oi=n(t(Di),4);Oi.nodeValue=` (needs setting up) rather than holding; a probe that
times out, or whose batch fails, still holds. This is the fresh-host case, where the probe runs before
the same config installs ufw or nftables. See
`;var ki=n(Oi);c(),r(Di);var Ai=n(Di);a(Ai,`id`,`verify`);var ji=n(Ai,2);p(ji,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">verify</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'token-present'</span><span class="token_punctuation">,</span>
	assertions<span class="token_operator">:</span> <span class="token_punctuation">[{</span>type<span class="token_operator">:</span> <span class="token_string">'path_exists'</span><span class="token_punctuation">,</span> path<span class="token_operator">:</span> <span class="token_string">'/home/deploy/.zap/api_token'</span><span class="token_punctuation">,</span> file_type<span class="token_operator">:</span> <span class="token_string">'file'</span><span class="token_punctuation">,</span> not_empty<span class="token_operator">:</span> <span class="token_boolean">true</span><span class="token_punctuation">}],</span>
<span class="token_punctuation">});</span>`});var Mi=n(ji,2);a(Mi,`id`,`assertions`);var Ni=n(Mi,6);a(Ni,`id`,`pipeline`);var Pi=n(Ni,2),Fi=n(t(Pi),2);Fi.nodeValue=` wetrun, a dry
run of a config that declares one always has a pending change (exit 2), and
`,c(2),r(Pi);var Ii=n(Pi);p(Ii,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">pipeline</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'migrate'</span><span class="token_punctuation">,</span>
	steps<span class="token_operator">:</span> <span class="token_punctuation">[</span>
		<span class="token_punctuation">{</span>id<span class="token_operator">:</span> <span class="token_string">'backup'</span><span class="token_punctuation">,</span> run<span class="token_operator">:</span> <span class="token_string">'pg_dump app > /tmp/app.sql'</span><span class="token_punctuation">},</span>
		<span class="token_punctuation">{</span>id<span class="token_operator">:</span> <span class="token_string">'apply'</span><span class="token_punctuation">,</span> run<span class="token_operator">:</span> <span class="token_string">'./migrate.sh'</span><span class="token_punctuation">},</span>
	<span class="token_punctuation">],</span>
<span class="token_punctuation">});</span>`});var Li=n(Ii),Ri=t(Li),zi=n(t(Ri),2);a(zi,`href`,`#steps`),c(),r(Ri),r(Li);var Bi=n(Li);a(Bi,`id`,`steps`);var Vi=n(Bi,2),Hi=n(t(Vi),14);Hi.nodeValue=`
only as `,c(6),r(Vi);var Ui=n(Vi);a(Ui,`id`,`build`);var Wi=n(Ui),Gi=t(Wi);Gi.nodeValue=`Builds a tool from a fetched source archive and installs it, for upstreams that
ship source and no prebuilt binary (zig, ghostty). The source is
`;var Ki=n(Gi,4);Ki.nodeValue=`, the local command
`;var qi=n(Ki,3);c(),r(Wi);var Ji=n(Wi);p(Ji,{lang:`ts`,dangerous_raw_html:`zap<span class="token_punctuation">.</span><span class="token_function">build</span><span class="token_punctuation">({</span>
	id<span class="token_operator">:</span> <span class="token_string">'ghostty'</span><span class="token_punctuation">,</span>
	source<span class="token_operator">:</span> <span class="token_punctuation">{</span>
		type<span class="token_operator">:</span> <span class="token_string">'remote'</span><span class="token_punctuation">,</span>
		url<span class="token_operator">:</span> <span class="token_string">'https://release.files.ghostty.org/1.3.1/ghostty-1.3.1.tar.gz'</span><span class="token_punctuation">,</span>
		extract<span class="token_operator">:</span> <span class="token_punctuation">{</span>type<span class="token_operator">:</span> <span class="token_string">'tar.gz'</span><span class="token_punctuation">,</span> strip_components<span class="token_operator">:</span> <span class="token_number">1</span><span class="token_punctuation">},</span>
		verify<span class="token_operator">:</span> <span class="token_punctuation">{</span>
			scheme<span class="token_operator">:</span> <span class="token_string">'minisign'</span><span class="token_punctuation">,</span>
			public_key<span class="token_operator">:</span> <span class="token_string">'RWQlAjJC23149WL2sEpT/l0QKy7hMIFhYdQOFy0Z7z7PbneUgvlsnYcV'</span><span class="token_punctuation">,</span>
		<span class="token_punctuation">},</span>
		<span class="token_comment">// blake3: '…',  // vendored pin (see below); omit to track via zap.lock</span>
	<span class="token_punctuation">},</span>
	run<span class="token_operator">:</span> <span class="token_string">'zig build -p $HOME/.local -Doptimize=ReleaseFast'</span><span class="token_punctuation">,</span>
	output<span class="token_operator">:</span> <span class="token_string">'$HOME/.local/bin/ghostty'</span><span class="token_punctuation">,</span>
<span class="token_punctuation">});</span>`});var Yi=n(Ji);a(Yi,`id`,`fields`);var $=n(Yi),Xi=t($),Zi=n(t(Xi),2);a(Zi,`href`,`#source`),c(),r(Xi),c(4),r($);var Qi=n($,2);a(Qi,`id`,`source`);var $i=n(Qi,2),ea=n(t($i)),ta=n(t(ea),2);a(ta,`href`,`#urls`);var na=n(ta);na.nodeValue=`). It may carry a
reference, resolved when Zap fetches; how the lock addresses it is in
`;var ra=n(na);c(),r(ea);var ia=n(ea),aa=n(t(ia),2);aa.textContent=`{type: 'none'}`;var oa=n(aa);oa.nodeValue=` is the
default; the other form is
`;var sa=n(oa);sa.textContent=`{type: 'tar.xz' | 'tar.gz', strip_components?: N}`,c(7),r(ia);var ca=n(ia,2),la=n(t(ca));la.nodeValue=` (optional): upstream-signature verification. See
`;var ua=n(la);a(ua,`href`,`#verification`),c(),r(ca);var da=n(ca),fa=n(t(da),7);fa.nodeValue=`, exit 1) in the read-only commands. See
`;var pa=n(fa);c(),r(da),r($i);var ma=n($i);a(ma,`id`,`verification`);var ha=n(ma,3),ga=n(t(ha),6);ga.nodeValue=`. Its exit
status is the verdict that lets the bytes be cached and pinned, so Zap refuses a
`;var _a=n(ga,6);_a.nodeValue=` leads with
`,c(4),r(ha);var va=n(ha,3);a(va,`id`,`detection`);var ya=n(va),ba=n(t(ya),10);ba.nodeValue=`
as declared. Detection compares it with the desired provenance, so a moved
upstream or a changed build rebuilds
(`;var xa=n(ba);c(),r(ya);var Sa=n(ya);a(Sa,`id`,`see-also`);var Ca=n(Sa),wa=t(Ca),Ta=t(wa);c(),r(wa);var Ea=n(wa),Da=t(Ea);c(),r(Ea);var Oa=n(Ea),ka=t(Oa);c(),r(Oa);var Aa=n(Oa),ja=t(Aa);c(3),r(Aa);var Ma=n(Aa),Na=t(Ma);c(),r(Ma);var Pa=n(Ma),Fa=t(Pa);c(3),r(Pa);var Ia=n(Pa),La=t(Ia);c(),r(Ia),r(Ca),re((e,ee,te,t,n,r,i,ne,o,s,c,re,l,u,d,f,p,ae,m)=>{a(ie,`href`,e),a(Me,`href`,ee),a(Ft,`href`,te),a(Sn,`href`,t),a(kn,`href`,n),a(Ln,`href`,r),a(Bn,`href`,i),a(ki,`href`,ne),a(qi,`href`,o),a(ra,`href`,s),a(pa,`href`,c),a(xa,`href`,re),a(Ta,`href`,l),a(Da,`href`,u),a(ka,`href`,d),a(ja,`href`,f),a(Na,`href`,p),a(Fa,`href`,ae),a(La,`href`,m)},[()=>u(`docs/env#target-categorized-resolution`),()=>u(`docs/lock#two-kinds-of-fetched-content`),()=>u(`docs/security#writes-on-the-host`),()=>u(`docs/recipes`),()=>u(`docs/lock#what-an-entry-holds`),()=>u(`docs/lock#two-kinds-of-fetched-content`),()=>u(`docs/detection#content-is-compared-by-digest`),()=>u(`docs/detection#kinds-that-read-a-failed-probe-as-absent`),()=>u(`docs/deploy#configuration`),()=>u(`docs/lock#what-an-entry-holds`),()=>u(`docs/lock#two-kinds-of-fetched-content`),()=>u(`docs/detection#build-exact-provenance-not-a-version-string`),()=>u(`docs/concepts`),()=>u(`docs/configs`),()=>u(`docs/detection`),()=>u(`docs/lock`),()=>u(`docs/env`),()=>u(`docs/deploy`),()=>u(`docs/recipes`)]),ne(e,i)},$$slots:{default:!0}})},$$slots:{default:!0}}),o()}export{m as t};