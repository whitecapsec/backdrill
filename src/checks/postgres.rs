//! Ephemeral Postgres check: load a restored `pg_dump` into a throwaway
//! cluster inside the drill's scratch dir and run SQL assertions against it.
//!
//! The cluster listens on a Unix socket only (no TCP), in a directory only
//! the cluster's OS user can reach, so `trust` auth is safe. It is always
//! stopped (`-m immediate`) and deleted when the check finishes.
//!
//! Note: loading a dump runs its SQL as a superuser, and a superuser can run
//! OS commands as the cluster user (`COPY ... TO PROGRAM`). That is not a
//! sandbox: prefer a dedicated unprivileged `run_as` user over the
//! `postgres` account of a host that also runs a production cluster.

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Duration;

use anyhow::{bail, Context, Result};
use tempfile::TempDir;

use super::Ctx;
use crate::exec;
use crate::policy::PostgresCheck;

/// Only names the socket file (`.s.PGSQL.5432`); the socket dir is private.
const PORT: &str = "5432";
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(15 * 60);
/// `sun_path` is 108 bytes on Linux, including the trailing NUL.
const MAX_SOCKET_PATH: usize = 107;

pub fn run(pg: &PostgresCheck, ctx: &Ctx) -> Result<String> {
    let src = ctx.resolve(&pg.dump)?;
    let meta = fs::metadata(&src).with_context(|| format!("dump {} missing from restore", pg.dump))?;
    if !meta.is_file() {
        bail!(
            "dump {} is not a regular file (directory-format dumps are not supported; use -Fc or plain SQL)",
            pg.dump
        );
    }
    let format = Format::detect(&src)?;
    let timeout = pg.timeout.unwrap_or(DEFAULT_TIMEOUT);

    match (&pg.run_as, is_root()?) {
        (None, true) => bail!(
            "backdrill runs as root and Postgres refuses to: set `run_as` on the postgres check \
             to an unprivileged OS user (e.g. a dedicated `backdrill-pg` account)"
        ),
        (Some(u), false) => bail!("run_as = {u:?} needs backdrill to run as root (it uses runuser)"),
        _ => {}
    }

    let mut c = Cluster::new(ctx.scratch, pg.bin_dir.clone(), pg.run_as.clone(), timeout)?;
    // The run_as user cannot read the root-owned restore tree, so stage a copy
    // inside the cluster dir (chowned below). A copy rather than a hard link:
    // the dump's SQL can act as that user and must not be able to alter the
    // restored file other checks look at.
    let dump = if pg.run_as.is_some() {
        let d = c.path("dump");
        fs::copy(&src, &d).with_context(|| format!("staging {} for the cluster user", pg.dump))?;
        d
    } else {
        src
    };
    c.grant(ctx.scratch, &dump)?;
    c.init()?;
    c.start()?;
    let version = c.query("SHOW server_version")?;
    let version = version.split_whitespace().next().unwrap_or("unknown").to_string();
    c.load(format, &dump)?;

    let mut ok = Vec::new();
    let mut failed = Vec::new();
    for q in &pg.queries {
        let label = format!("`{}`", short(&q.sql));
        match c.query(&q.sql).and_then(|got| Ok((compare(&got, &q.expect)?, got))) {
            Ok((true, got)) => ok.push(format!("{label}={got} ({})", q.expect.trim())),
            Ok((false, got)) => failed.push(format!("{label}: got {got:?}, expected {}", q.expect.trim())),
            Err(e) => failed.push(format!("{label}: {e:#}")),
        }
    }
    let n = pg.queries.len();
    let head = format!("loaded {} dump ({}) into postgres {version}", format.name(), human_bytes(meta.len()));
    if !failed.is_empty() {
        bail!("{head}; {}/{n} queries failed: {}", failed.len(), failed.join("; "));
    }
    Ok(if n == 0 { head } else { format!("{head}; {n}/{n} queries ok: {}", ok.join(", ")) })
}

/// Evaluate an assertion `expect` against a query result.
///
/// `expect` is an optional operator (`>=`, `<=`, `!=`, `==`, `=`, `>`, `<`)
/// followed by a value. With an operator, numbers compare numerically;
/// otherwise `=`/`==`/`!=` compare trimmed strings and ordering is an error.
/// Without an operator the trimmed strings must match exactly.
fn compare(actual: &str, expect: &str) -> Result<bool> {
    let actual = actual.trim();
    let expect = expect.trim();
    // Two-char operators first so `>=` is not read as `>` + "=...".
    let Some((op, want)) = [">=", "<=", "!=", "==", "=", ">", "<"]
        .iter()
        .find_map(|op| expect.strip_prefix(op).map(|rest| (*op, rest.trim())))
    else {
        return Ok(actual == expect);
    };
    let num = |s: &str| s.parse::<f64>().ok().filter(|f| f.is_finite());
    if let (Some(a), Some(w)) = (num(actual), num(want)) {
        return Ok(match op {
            ">=" => a >= w,
            "<=" => a <= w,
            ">" => a > w,
            "<" => a < w,
            "!=" => a != w,
            _ => a == w,
        });
    }
    match op {
        "=" | "==" => Ok(actual == want),
        "!=" => Ok(actual != want),
        _ => bail!("cannot compare non-numeric {actual:?} {op} {want:?}"),
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Format {
    /// `pg_dump -Fc`
    Custom,
    /// `pg_dump -Ft`
    Tar,
    Plain,
}

impl Format {
    fn detect(p: &Path) -> Result<Self> {
        let mut head = Vec::with_capacity(512);
        File::open(p)?.take(512).read_to_end(&mut head)?;
        Ok(if head.starts_with(b"PGDMP") {
            Format::Custom
        } else if head.get(257..262) == Some(b"ustar") {
            Format::Tar
        } else if head.starts_with(&[0x1f, 0x8b]) {
            bail!("dump is gzip-compressed; store it uncompressed or use pg_dump -Fc")
        } else {
            Format::Plain
        })
    }
    fn name(self) -> &'static str {
        match self {
            Format::Custom => "custom",
            Format::Tar => "tar",
            Format::Plain => "plain SQL",
        }
    }
}

/// A throwaway cluster in `<scratch>/pg-XXXX/{data,sock,log}`. Dropping it
/// stops the server, restores directory modes and deletes the directory.
struct Cluster {
    dir: TempDir,
    bin: Option<PathBuf>,
    run_as: Option<String>,
    timeout: Duration,
    started: bool,
    /// Directories whose mode `grant` changed, with their original mode.
    chmodded: Vec<(PathBuf, u32)>,
}

impl Cluster {
    fn new(scratch: &Path, bin: Option<PathBuf>, run_as: Option<String>, timeout: Duration) -> Result<Self> {
        let dir = tempfile::Builder::new()
            .prefix("pg-")
            .permissions(fs::Permissions::from_mode(0o700))
            .tempdir_in(scratch)
            .context("creating cluster dir")?;
        let c = Cluster { dir, bin, run_as, timeout, started: false, chmodded: vec![] };
        let sock = c.sock();
        if sock.as_os_str().len() + ".s.PGSQL.".len() + PORT.len() > MAX_SOCKET_PATH {
            bail!("socket path under {} is too long for a Unix socket; use a shorter scratch_dir", sock.display());
        }
        fs::DirBuilder::new().mode(0o700).create(&sock)?;
        Ok(c)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }
    fn sock(&self) -> PathBuf {
        self.path("sock")
    }

    /// Let the `run_as` user reach and own the cluster dir; no-op otherwise.
    ///
    /// drill.rs creates `<scratch_base>/backdrill-XXXX` (ctx.scratch's parent)
    /// 0700 as root, so the user cannot traverse to the cluster. We add
    /// search-only bits (g+x,o+x: 0700 -> 0711, no listing) to ctx.scratch and
    /// to its parent only when that is a `backdrill-*` dir, i.e. never to
    /// anything outside the drill's own temp dir. The trade-off is that the
    /// user could open world-readable restored files by exact path. Modes
    /// are restored on drop. `probe` must be readable by the user afterwards.
    fn grant(&mut self, scratch: &Path, probe: &Path) -> Result<()> {
        let Some(user) = self.run_as.clone() else { return Ok(()) };
        let parent =
            scratch.parent().filter(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("backdrill-")));
        for d in std::iter::once(scratch).chain(parent) {
            let mode = fs::metadata(d)?.permissions().mode() & 0o7777;
            if mode & 0o011 != 0o011 {
                fs::set_permissions(d, fs::Permissions::from_mode(mode | 0o011))
                    .with_context(|| format!("chmod {}", d.display()))?;
                self.chmodded.push((d.to_path_buf(), mode));
            }
        }
        let mut chown = Command::new("chown");
        chown.args(["-R", &user, "--"]).arg(self.dir.path());
        exec::run_ok(&mut chown, Some(self.timeout)).context("chown cluster dir")?;
        let mut test = self.cmd("test");
        test.arg("-r").arg(probe);
        if !exec::run(&mut test, Some(self.timeout))?.status.success() {
            bail!(
                "OS user {user:?} cannot read {}; every directory above the scratch dir must be \
                 traversable (o+x) by it -- check evidence.scratch_dir",
                probe.display()
            );
        }
        Ok(())
    }

    /// Command for a Postgres binary, dropping privileges if configured.
    fn cmd(&self, prog: &str) -> Command {
        let prog = match &self.bin {
            Some(d) if prog != "test" => d.join(prog), // `test` is coreutils
            _ => PathBuf::from(prog),
        };
        let mut c = match &self.run_as {
            Some(u) => {
                let mut c = Command::new(runuser());
                c.args(["-u", u, "--"]).arg(prog);
                c
            }
            None => Command::new(prog),
        };
        // Ambient PGHOST/PGOPTIONS/PGSERVICE/... must not redirect or alter
        // our clients. The cwd must be readable by the user: initdb and
        // postgres call getcwd().
        for (k, _) in std::env::vars_os() {
            if k.to_string_lossy().starts_with("PG") {
                c.env_remove(k);
            }
        }
        c.current_dir(self.dir.path());
        c
    }

    /// Run a command; on failure report `what` and the stderr tail.
    fn exec(&self, what: &str, cmd: &mut Command) -> Result<Output> {
        let out = exec::run(cmd, Some(self.timeout)).with_context(|| what.to_string())?;
        if !out.status.success() {
            bail!("{what} failed ({}): {}", out.status, exec::tail(&out.stderr, 1500));
        }
        Ok(out)
    }

    fn conn(&self, c: &mut Command) {
        c.arg("-h").arg(self.sock()).args(["-p", PORT, "-U", "postgres"]);
    }

    fn psql(&self) -> Command {
        let mut c = self.cmd("psql");
        c.args(["-X", "-q", "-v", "ON_ERROR_STOP=1", "-d", "postgres"]);
        self.conn(&mut c);
        c
    }

    fn init(&self) -> Result<()> {
        // --locale=C keeps initdb independent of the host's installed locales.
        let mut c = self.cmd("initdb");
        c.args(["-D", "data", "-U", "postgres", "-A", "trust", "--no-sync", "-E", "UTF8", "--locale=C"]);
        self.exec("initdb", &mut c)?;
        // Settings go in postgresql.conf rather than `pg_ctl -o`, which pg_ctl
        // hands to /bin/sh: no shell quoting of the scratch path to get wrong.
        let sock = self.sock().to_string_lossy().into_owned();
        if sock.contains(',') {
            bail!("scratch path {sock:?} contains a comma, which Postgres cannot use as a socket dir");
        }
        let conf = format!(
            "\n# backdrill: socket-only throwaway cluster\nlisten_addresses = ''\n\
             unix_socket_directories = '{}'\nunix_socket_permissions = 0700\nport = {PORT}\n\
             fsync = off\nsynchronous_commit = off\nfull_page_writes = off\n",
            sock.replace('\\', "\\\\").replace('\'', "''")
        );
        let mut f = fs::OpenOptions::new().append(true).open(self.path("data/postgresql.conf"))?;
        std::io::Write::write_all(&mut f, conf.as_bytes())?;
        Ok(())
    }

    fn start(&mut self) -> Result<()> {
        // Mark started first: a start that times out may still leave a postmaster.
        self.started = true;
        let secs = self.timeout.as_secs().max(1).to_string();
        let mut c = self.cmd("pg_ctl");
        c.args(["-D", "data", "-w", "-t", &secs, "-l", "log", "start"]);
        self.exec("pg_ctl start", &mut c).map_err(|e| {
            let log = fs::read(self.path("log")).unwrap_or_default();
            e.context(format!("server log: {}", exec::tail(&log, 1500)))
        })?;
        Ok(())
    }

    fn load(&self, format: Format, dump: &Path) -> Result<()> {
        let what = format!("loading {} dump", format.name());
        if format == Format::Plain {
            self.create_roles(&plain_dump_roles(dump)?)?;
            let mut c = self.psql();
            c.arg("-f").arg(dump);
            self.exec(&what, &mut c)?;
        } else {
            let mut c = self.cmd("pg_restore");
            c.args(["--no-owner", "--no-privileges", "--exit-on-error", "-d", "postgres"]);
            self.conn(&mut c);
            c.arg(dump);
            self.exec(&what, &mut c)?;
        }
        Ok(())
    }

    fn create_roles(&self, roles: &BTreeSet<String>) -> Result<()> {
        if roles.is_empty() {
            return Ok(());
        }
        // Names were validated by `role_name` (no `$`), so dollar quoting is safe.
        let sql: String = roles
            .iter()
            .map(|r| format!("DO $$BEGIN CREATE ROLE {r} NOLOGIN; EXCEPTION WHEN duplicate_object THEN NULL; END$$;"))
            .collect();
        let mut c = self.psql();
        c.arg("-c").arg(sql);
        self.exec("creating roles referenced by the dump", &mut c)?;
        Ok(())
    }

    /// First column of the first row, trimmed.
    fn query(&self, sql: &str) -> Result<String> {
        let mut c = self.psql();
        c.args(["-A", "-t", "-F", "\x1f", "-c", sql]);
        let out = exec::run(&mut c, Some(self.timeout))?;
        if !out.status.success() {
            bail!("query error: {}", exec::tail(&out.stderr, 300));
        }
        let s = String::from_utf8_lossy(&out.stdout);
        Ok(s.lines().next().unwrap_or("").split('\x1f').next().unwrap_or("").trim().to_string())
    }
}

impl Drop for Cluster {
    fn drop(&mut self) {
        if self.started {
            let mut c = self.cmd("pg_ctl");
            c.args(["-D", "data", "-m", "immediate", "stop"]);
            let _ = exec::run(&mut c, Some(Duration::from_secs(60)));
        }
        for (d, mode) in &self.chmodded {
            let _ = fs::set_permissions(d, fs::Permissions::from_mode(*mode));
        }
    }
}

/// Roles a plain dump assigns objects to. `pg_dump` without `--no-owner`
/// emits `ALTER ... OWNER TO app;` and `GRANT ... TO reader;`, which abort an
/// ON_ERROR_STOP load on a fresh cluster, so we pre-create them (NOLOGIN).
/// Streams the file; COPY data blocks are skipped without decoding.
fn plain_dump_roles(path: &Path) -> Result<BTreeSet<String>> {
    let mut r = BufReader::new(File::open(path)?);
    let (mut line, mut in_copy, mut roles) = (Vec::new(), false, BTreeSet::new());
    loop {
        line.clear();
        if r.read_until(b'\n', &mut line)? == 0 {
            return Ok(roles);
        }
        let l = line.trim_ascii_end();
        if in_copy {
            in_copy = l != b"\\.";
            continue;
        }
        let l = match l {
            _ if l.starts_with(b"COPY ") => {
                in_copy = l.ends_with(b"FROM stdin;");
                continue;
            }
            _ if l.starts_with(b"ALTER ") || l.starts_with(b"GRANT ") || l.starts_with(b"REVOKE ") => {
                String::from_utf8_lossy(l)
            }
            _ => continue,
        };
        let tail = if l.starts_with("ALTER ") {
            l.rsplit_once(" OWNER TO ").map(|x| x.1)
        } else if l.starts_with("GRANT ") {
            l.rsplit_once(" TO ").map(|x| x.1)
        } else {
            l.rsplit_once(" FROM ").map(|x| x.1)
        };
        let name = tail.map(|t| t.trim_end_matches(';').trim_end_matches(" WITH GRANT OPTION"));
        if let Some(n) = name.filter(|n| role_name(n)) {
            roles.insert(n.to_string());
        }
    }
}

/// A role identifier as pg_dump prints it (lowercase bare or double-quoted),
/// excluding built-ins. Uppercase bare words are keywords like PUBLIC.
fn role_name(n: &str) -> bool {
    let bare = n.starts_with(|c: char| c.is_ascii_lowercase() || c == '_')
        && n.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    let quoted = n.len() > 2 && n.starts_with('"') && n.ends_with('"') && !n[1..n.len() - 1].contains(['"', '$']);
    (bare || quoted) && n != "postgres" && !n.trim_start_matches('"').starts_with("pg_")
}

fn runuser() -> &'static str {
    ["/usr/sbin/runuser", "/sbin/runuser"].into_iter().find(|p| Path::new(p).exists()).unwrap_or("runuser")
}

/// Postgres checks the effective uid, so we do too.
fn is_root() -> Result<bool> {
    if let Ok(s) = fs::read_to_string("/proc/self/status") {
        // `Uid:\treal\teffective\tsaved\tfs`
        if let Some(l) = s.lines().find(|l| l.starts_with("Uid:")) {
            return Ok(l.split_whitespace().nth(2) == Some("0"));
        }
    }
    let out = exec::run_ok(Command::new("id").arg("-u"), Some(Duration::from_secs(10)))?;
    Ok(String::from_utf8_lossy(&out.stdout).trim() == "0")
}

fn short(sql: &str) -> String {
    let s = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    match s.char_indices().nth(60) {
        Some((i, _)) => format!("{}...", &s[..i]),
        None => s,
    }
}

fn human_bytes(n: u64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"];
    let mut v = n as f64;
    let mut u = 0;
    while v >= 1000.0 && u < units.len() - 1 {
        v /= 1000.0;
        u += 1;
    }
    if u == 0 {
        format!("{n} B")
    } else {
        format!("{v:.1} {}", units[u])
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend::Snapshot;
    use crate::policy::SqlAssertion;

    #[test]
    fn compare_numeric() {
        assert!(compare("1200", ">= 1000").unwrap());
        assert!(!compare("999", ">=1000").unwrap());
        assert!(compare("5", "<= 5").unwrap());
        assert!(compare("4", "< 5").unwrap());
        assert!(compare("6", "> 5.5").unwrap());
        assert!(compare("0", "= 0").unwrap());
        assert!(compare("0.0", "== 0").unwrap());
        assert!(compare(" 1 ", "!= 0").unwrap());
        assert!(!compare("0", "!= 0").unwrap());
        assert!(compare("1e3", "= 1000").unwrap());
    }

    #[test]
    fn compare_strings() {
        assert!(compare("t", "t").unwrap());
        assert!(!compare("f", "t").unwrap());
        assert!(compare("paid\n", "= paid").unwrap());
        assert!(compare("paid", "== paid").unwrap());
        assert!(compare("paid", "!= refunded").unwrap());
        assert!(!compare("paid", "!= paid").unwrap());
        // No operator: exact (trimmed) match, numbers included.
        assert!(!compare("1000.0", "1000").unwrap());
        assert!(compare("", "").unwrap());
        assert!(compare("NaN", "= NaN").unwrap());
        assert!(compare("abc", "> 5").is_err());
        assert!(compare("5", "< abc").is_err());
    }

    #[test]
    fn roles_from_plain_dump() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("x.sql");
        fs::write(
            &p,
            "ALTER TABLE public.t OWNER TO app;\nALTER SCHEMA public OWNER TO pg_database_owner;\n\
             COPY public.t (a) FROM stdin;\nGRANT x TO evil;\n\\.\n\
             GRANT SELECT ON TABLE public.t TO \"Read Only\";\nREVOKE ALL ON SCHEMA public FROM PUBLIC;\n\
             GRANT ALL ON TABLE public.t TO postgres;\nALTER TABLE x OWNER TO bad$$name;\n",
        )
        .unwrap();
        let got: Vec<String> = plain_dump_roles(&p).unwrap().into_iter().collect();
        assert_eq!(got, ["\"Read Only\"", "app"]);
    }

    #[test]
    fn format_and_sizes() {
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("f");
        fs::write(&p, "PGDMP\x01\x0f").unwrap();
        assert_eq!(Format::detect(&p).unwrap(), Format::Custom);
        fs::write(&p, "-- PostgreSQL database dump\n").unwrap();
        assert_eq!(Format::detect(&p).unwrap(), Format::Plain);
        fs::write(&p, [0x1f, 0x8b, 8]).unwrap();
        assert!(Format::detect(&p).is_err());
        assert_eq!(human_bytes(512), "512 B");
        assert_eq!(human_bytes(12_345_678), "12.3 MB");
    }

    // ---- integration: needs Postgres 16 binaries; skipped when absent ----

    const PG16: &str = "/usr/lib/postgresql/16/bin";
    const SQL: &str = "CREATE TABLE public.orders (id int PRIMARY KEY, status text NOT NULL);\n\
        ALTER TABLE public.orders OWNER TO app;\n\
        COPY public.orders (id, status) FROM stdin;\n1\tpaid\n2\tpaid\n3\trefunded\n\\.\n\
        INSERT INTO public.orders SELECT g, 'paid' FROM generate_series(4, 1200) g;\n\
        GRANT SELECT ON TABLE public.orders TO reader;\n";

    fn pg16() -> Option<PathBuf> {
        let d = PathBuf::from(PG16);
        d.join("initdb").exists().then_some(d)
    }

    fn run_as() -> Option<String> {
        is_root().unwrap().then(|| "postgres".to_string())
    }

    /// Lay out a drill dir like drill.rs does and run the check on `dump`.
    fn drill(dump: &[u8], queries: &[(&str, &str)]) -> Result<String> {
        let base = tempfile::Builder::new().prefix("backdrill-").tempdir().unwrap();
        // drill.rs intends a private (0700) drill dir; make sure we start there.
        fs::set_permissions(base.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let (restore, work) = (base.path().join("restore"), base.path().join("work"));
        fs::create_dir_all(restore.join("var/backup")).unwrap();
        fs::create_dir(&work).unwrap();
        fs::write(restore.join("var/backup/db.dump"), dump).unwrap();
        let snap =
            Snapshot { id: "0".repeat(64), time: chrono::Utc::now(), hostname: None, paths: vec![], tags: vec![] };
        let ctx = Ctx { restore_root: &restore, snapshot: &snap, asset: "db", scratch: &work };
        let pg = PostgresCheck {
            dump: "/var/backup/db.dump".into(),
            bin_dir: pg16(),
            run_as: run_as(),
            timeout: Some(Duration::from_secs(120)),
            queries: queries.iter().map(|(s, e)| SqlAssertion { sql: s.to_string(), expect: e.to_string() }).collect(),
        };
        let r = run(&pg, &ctx);
        // The cluster dir must be gone, and the modes we touched restored.
        assert_eq!(fs::read_dir(&work).unwrap().count(), 0);
        assert_eq!(fs::metadata(base.path()).unwrap().permissions().mode() & 0o777, 0o700);
        r
    }

    /// Build a `pg_dump -Fc` dump of `SQL` using a source cluster.
    fn custom_dump() -> Vec<u8> {
        let base = tempfile::Builder::new().prefix("backdrill-").tempdir().unwrap();
        let mut c = Cluster::new(base.path(), pg16(), run_as(), Duration::from_secs(120)).unwrap();
        let src = c.path("src.sql");
        fs::write(&src, SQL).unwrap();
        c.grant(base.path(), &src).unwrap();
        c.init().unwrap();
        c.start().unwrap();
        c.load(Format::Plain, &src).unwrap();
        let mut d = c.cmd("pg_dump");
        d.args(["-Fc", "-f", "out.dump", "-d", "postgres"]);
        c.conn(&mut d);
        c.exec("pg_dump", &mut d).unwrap();
        fs::read(c.path("out.dump")).unwrap()
    }

    const GOOD: &[(&str, &str)] = &[
        ("SELECT count(*) FROM orders", ">= 1000"),
        ("SELECT status FROM orders WHERE id = 3", "refunded"),
        ("SELECT count(*), 'ignored' FROM orders WHERE status = 'refunded'", "= 1"),
    ];

    #[test]
    fn postgres_plain_dump_passes_and_fails() {
        if pg16().is_none() {
            eprintln!("skipping: {PG16}/initdb not found");
            return;
        }
        let ok = drill(SQL.as_bytes(), GOOD).unwrap();
        eprintln!("pass: {ok}");
        assert!(ok.contains("loaded plain SQL dump") && ok.contains("3/3 queries ok"), "{ok}");
        assert!(ok.contains("=1200 (>= 1000)"), "{ok}");

        let bad = [("SELECT count(*) FROM orders", "> 5000"), ("SELECT nope FROM orders", "1"), GOOD[1]];
        let e = format!("{:#}", drill(SQL.as_bytes(), &bad).unwrap_err());
        eprintln!("fail: {e}");
        assert!(e.contains("2/3 queries failed") && e.contains("got \"1200\", expected > 5000"), "{e}");
        assert!(e.contains("nope"), "{e}");

        let e = format!("{:#}", drill(b"CREATE TABLE broken (;\n", &[]).unwrap_err());
        assert!(e.contains("loading plain SQL dump failed") && e.contains("syntax error"), "{e}");
    }

    #[test]
    fn postgres_custom_dump_passes() {
        if pg16().is_none() {
            eprintln!("skipping: {PG16}/initdb not found");
            return;
        }
        let ok = drill(&custom_dump(), GOOD).unwrap();
        assert!(ok.contains("loaded custom dump") && ok.contains("into postgres 16."), "{ok}");
        assert!(ok.contains("3/3 queries ok"), "{ok}");
    }

    #[test]
    fn postgres_root_without_run_as_fails_fast() {
        if !is_root().unwrap() {
            return;
        }
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("db.sql"), "SELECT 1;").unwrap();
        let snap =
            Snapshot { id: "0".repeat(64), time: chrono::Utc::now(), hostname: None, paths: vec![], tags: vec![] };
        let ctx = Ctx { restore_root: d.path(), snapshot: &snap, asset: "db", scratch: d.path() };
        let pg = PostgresCheck { dump: "db.sql".into(), bin_dir: None, run_as: None, timeout: None, queries: vec![] };
        let e = run(&pg, &ctx).unwrap_err().to_string();
        assert!(e.contains("run_as"), "{e}");
        assert!(run(&PostgresCheck { dump: "nope.sql".into(), ..pg }, &ctx)
            .unwrap_err()
            .to_string()
            .contains("missing"));
    }
}
