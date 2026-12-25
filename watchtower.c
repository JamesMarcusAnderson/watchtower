/* watchtower.c — Watchtower v0.1
 *
 * A zero-dependency C11 agent harness: a tool registry, an append-only
 * task queue, a scheduler, an append-only audit log, and a human
 * approval gate that is architecture, not an option. A gated task
 * cannot execute until an approval artifact exists on disk.
 *
 * Pure C11 + POSIX. No external libraries. Builds anywhere a C
 * compiler exists: cc -std=c11 -o watchtower watchtower.c
 *
 * Home directory: $WATCHTOWER_HOME, default "." (current directory).
 * Layout inside home:
 *   queue.jsonl    append-only task queue (never rewritten)
 *   audit.log      append-only audit log (never rewritten)
 *   tools.d/       tool descriptors: <name>.tool
 *   jobs.d/        schedule entries:   <name>.job
 *   pending/       gated tasks waiting for a human
 *   approvals/     approval artifacts: <task-id>.ok
 *   results/       <task-id>.json summary, .out stdout, .err stderr
 *   state/         sequence counter, scheduler last-run stamps
 */

#define _POSIX_C_SOURCE 200809L

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#ifndef PATH_MAX
#define PATH_MAX 4096
#endif

#define WT_VERSION "0.1.0"
#define LINE_CAP 8192
#define FIELD_CAP 1024

/* Checked snprintf: returns the number of bytes written, or -1 on
 * error or truncation (never a would-be length). Using one wrapper
 * everywhere keeps every format call truncation-checked by contract. */
static int sprint(char *out, size_t cap, const char *fmt, ...) {
    va_list ap;
    va_start(ap, fmt);
    int n = vsnprintf(out, cap, fmt, ap);
    va_end(ap);
    if (n < 0) {
        if (cap) out[0] = '\0';
        return -1;
    }
    if ((size_t)n >= cap) return -1;
    return n;
}

/* ------------------------------------------------------------------ */
/* small utilities                                                     */
/* ------------------------------------------------------------------ */

static const char *wt_home(void) {
    const char *h = getenv("WATCHTOWER_HOME");
    return (h && *h) ? h : ".";
}

static void pjoin(char *out, size_t cap, const char *a, const char *b) {
    sprint(out, cap, "%s/%s", a, b);
}

static bool file_exists(const char *path) {
    struct stat st;
    return stat(path, &st) == 0;
}

static void mkdir_if_missing(const char *path) {
    if (mkdir(path, 0777) != 0 && errno != EEXIST) {
        /* non-fatal here; doctor reports real problems */
    }
}

static void ensure_dirs(void) {
    char p[PATH_MAX];
    const char *dirs[] = {"tools.d", "jobs.d", "pending",
                          "approvals", "results", "state"};
    mkdir_if_missing(wt_home());
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        pjoin(p, sizeof(p), wt_home(), dirs[i]);
        mkdir_if_missing(p);
    }
}

static long long now_epoch(void) {
    return (long long)time(NULL);
}

static void now_iso(char *buf, size_t cap) {
    time_t t = time(NULL);
    struct tm tmv;
    localtime_r(&t, &tmv);
    strftime(buf, cap, "%Y-%m-%dT%H:%M:%S%z", &tmv);
}

/* Append one line to a file, creating it if needed. Returns 0 on ok. */
static int append_line(const char *path, const char *line) {
    FILE *f = fopen(path, "a");
    if (!f) return -1;
    fputs(line, f);
    if (line[0] && line[strlen(line) - 1] != '\n') fputc('\n', f);
    fclose(f);
    return 0;
}

static int write_file(const char *path, const char *content) {
    FILE *f = fopen(path, "w");
    if (!f) return -1;
    fputs(content, f);
    fclose(f);
    return 0;
}

/* ------------------------------------------------------------------ */
/* audit log — append-only, one timestamped line per event             */
/* ------------------------------------------------------------------ */

static void audit(const char *event, const char *detail) {
    char path[PATH_MAX], ts[64], line[LINE_CAP];
    pjoin(path, sizeof(path), wt_home(), "audit.log");
    now_iso(ts, sizeof(ts));
    sprint(line, sizeof(line), "%s %s %s", ts, event, detail ? detail : "");
    append_line(path, line);
}

/* ------------------------------------------------------------------ */
/* minimal hand-written JSON emit/extract (flat objects, string values)*/
/* ------------------------------------------------------------------ */

static void json_escape(const char *in, char *out, size_t cap) {
    size_t n = 0;
    for (const char *p = in; *p && n + 7 < cap; p++) {
        unsigned char c = (unsigned char)*p;
        const char *rep = NULL;
        char ubuf[8];
        switch (c) {
            case '"':  rep = "\\\""; break;
            case '\\': rep = "\\\\"; break;
            case '\n': rep = "\\n";  break;
            case '\r': rep = "\\r";  break;
            case '\t': rep = "\\t";  break;
            default:
                if (c < 0x20) {
                    sprint(ubuf, sizeof(ubuf), "\\u%04x", c);
                    rep = ubuf;
                }
                break;
        }
        if (rep) {
            size_t rl = strlen(rep);
            memcpy(out + n, rep, rl);
            n += rl;
        } else {
            out[n++] = (char)c;
        }
    }
    out[n] = '\0';
}

/* Find "key" : "value" in a flat JSON object; unescape into out. */
static bool json_get_str(const char *line, const char *key,
                         char *out, size_t cap) {
    char pat[96];
    sprint(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    p = strchr(p, ':');
    if (!p) return false;
    p++;
    while (*p == ' ' || *p == '\t') p++;
    if (*p != '"') return false;
    p++;
    size_t n = 0;
    while (*p && *p != '"') {
        char c = *p;
        if (c == '\\' && p[1]) {
            p++;
            switch (*p) {
                case 'n': c = '\n'; break;
                case 't': c = '\t'; break;
                case 'r': c = '\r'; break;
                default:  c = *p;   break;
            }
        }
        if (n + 1 < cap) out[n++] = c;
        p++;
    }
    out[n] = '\0';
    return true;
}

static bool json_get_ll(const char *line, const char *key, long long *out) {
    char pat[96];
    sprint(pat, sizeof(pat), "\"%s\"", key);
    const char *p = strstr(line, pat);
    if (!p) return false;
    p += strlen(pat);
    p = strchr(p, ':');
    if (!p) return false;
    p++;
    char *end = NULL;
    long long v = strtoll(p, &end, 10);
    if (end == p) return false;
    *out = v;
    return true;
}

/* ------------------------------------------------------------------ */
/* key=value descriptor files (tools.d/<name>.tool, jobs.d/<name>.job) */
/* ------------------------------------------------------------------ */

/* Look up key in a key=value file. Returns true and fills out if found. */
static bool kv_get(const char *path, const char *key, char *out, size_t cap) {
    FILE *f = fopen(path, "r");
    if (!f) return false;
    char line[LINE_CAP];
    bool found = false;
    size_t klen = strlen(key);
    while (fgets(line, sizeof(line), f)) {
        if (strncmp(line, key, klen) == 0 && line[klen] == '=') {
            const char *v = line + klen + 1;
            size_t vl = strlen(v);
            while (vl && (v[vl - 1] == '\n' || v[vl - 1] == '\r')) vl--;
            if (vl >= cap) vl = cap - 1;
            memcpy(out, v, vl);
            out[vl] = '\0';
            found = true;
            break;
        }
    }
    fclose(f);
    return found;
}

typedef struct {
    char name[FIELD_CAP];
    char command[LINE_CAP];
    char description[FIELD_CAP];
    bool gated;
} tool_t;

static bool tool_load(const char *name, tool_t *t) {
    char path[PATH_MAX], fname[FIELD_CAP + 8], gbuf[32];
    sprint(fname, sizeof(fname), "%s.tool", name);
    pjoin(path, sizeof(path), wt_home(), "tools.d");
    char full[PATH_MAX];
    pjoin(full, sizeof(full), path, fname);
    if (!file_exists(full)) return false;
    memset(t, 0, sizeof(*t));
    sprint(t->name, sizeof(t->name), "%s", name);
    if (!kv_get(full, "command", t->command, sizeof(t->command))) return false;
    kv_get(full, "description", t->description, sizeof(t->description));
    t->gated = kv_get(full, "gated", gbuf, sizeof(gbuf)) &&
               strcmp(gbuf, "yes") == 0;
    return true;
}

/* ------------------------------------------------------------------ */
/* task ids: t<epoch>_<seq>, seq persisted in state/seq                */
/* ------------------------------------------------------------------ */

static void next_id(char *out, size_t cap) {
    char path[PATH_MAX], buf[64] = "0";
    pjoin(path, sizeof(path), wt_home(), "state/seq");
    FILE *f = fopen(path, "r");
    if (f) {
        if (!fgets(buf, sizeof(buf), f)) buf[0] = '0';
        fclose(f);
    }
    long long seq = strtoll(buf, NULL, 10) + 1;
    sprint(buf, sizeof(buf), "%lld", seq);
    write_file(path, buf);
    sprint(out, cap, "t%lld_%06lld", now_epoch(), seq);
}

/* ------------------------------------------------------------------ */
/* enqueue: append one task line to queue.jsonl                        */
/* ------------------------------------------------------------------ */

static int do_enqueue(const char *tool, const char *payload,
                      const char *gate, long long due,
                      char *id_out, size_t id_cap) {
    char id[128];
    next_id(id, sizeof(id));
    char etool[LINE_CAP], epayload[LINE_CAP * 2], egate[128];
    json_escape(tool, etool, sizeof(etool));
    json_escape(payload, epayload, sizeof(epayload));
    json_escape(gate, egate, sizeof(egate));
    char line[LINE_CAP * 3];
    if (sprint(line, sizeof(line),
               "{\"id\":\"%s\",\"tool\":\"%s\",\"gate\":\"%s\","
               "\"due\":%lld,\"payload\":\"%s\"}",
               id, etool, egate, due, epayload) < 0) {
        fprintf(stderr, "watchtower: payload too large to enqueue\n");
        return -1;
    }
    char qpath[PATH_MAX];
    pjoin(qpath, sizeof(qpath), wt_home(), "queue.jsonl");
    if (append_line(qpath, line) != 0) {
        fprintf(stderr, "watchtower: cannot write queue: %s\n", strerror(errno));
        return -1;
    }
    char detail[LINE_CAP];
    sprint(detail, sizeof(detail), "id=%s tool=%s gate=%s", id, tool, gate);
    audit("enqueue", detail);
    if (id_out) sprint(id_out, id_cap, "%s", id);
    return 0;
}

/* ------------------------------------------------------------------ */
/* execution: run a tool with the request JSON on stdin, capture all   */
/* ------------------------------------------------------------------ */

static int execute_task(const char *id, const tool_t *tool,
                        const char *payload) {
    char dir[PATH_MAX], req[PATH_MAX], outp[PATH_MAX], errp[PATH_MAX];
    pjoin(dir, sizeof(dir), wt_home(), "results");
    char fname[FIELD_CAP];
    sprint(fname, sizeof(fname), "%s.req", id);
    pjoin(req, sizeof(req), wt_home(), "state");
    char reqfull[PATH_MAX];
    pjoin(reqfull, sizeof(reqfull), req, fname);
    /* request document handed to the tool on stdin */
    char epayload[LINE_CAP * 2], etool[LINE_CAP];
    json_escape(payload, epayload, sizeof(epayload));
    json_escape(tool->name, etool, sizeof(etool));
    char doc[LINE_CAP * 3];
    sprint(doc, sizeof(doc),
             "{\"id\":\"%s\",\"tool\":\"%s\",\"payload\":\"%s\"}\n",
             id, etool, epayload);
    if (write_file(reqfull, doc) != 0) return -1;

    sprint(fname, sizeof(fname), "%s.out", id);
    pjoin(outp, sizeof(outp), dir, fname);
    sprint(fname, sizeof(fname), "%s.err", id);
    pjoin(errp, sizeof(errp), dir, fname);

    pid_t pid = fork();
    if (pid < 0) return -1;
    if (pid == 0) {
        int in = open(reqfull, O_RDONLY);
        int out = open(outp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
        int err = open(errp, O_WRONLY | O_CREAT | O_TRUNC, 0666);
        if (in < 0 || out < 0 || err < 0) _exit(127);
        dup2(in, STDIN_FILENO);
        dup2(out, STDOUT_FILENO);
        dup2(err, STDERR_FILENO);
        execl("/bin/sh", "sh", "-c", tool->command, (char *)NULL);
        _exit(127);
    }
    int status = 0;
    while (waitpid(pid, &status, 0) < 0) {
        if (errno != EINTR) return -1;
    }
    int rc;
    if (WIFEXITED(status)) rc = WEXITSTATUS(status);
    else if (WIFSIGNALED(status)) rc = 128 + WTERMSIG(status);
    else rc = -1;

    /* machine-readable result summary */
    sprint(fname, sizeof(fname), "%s.json", id);
    char sum[PATH_MAX];
    pjoin(sum, sizeof(sum), dir, fname);
    char sdoc[LINE_CAP];
    sprint(sdoc, sizeof(sdoc),
             "{\"id\":\"%s\",\"tool\":\"%s\",\"exit\":%d,"
             "\"status\":\"%s\"}\n",
             id, etool, rc, rc == 0 ? "complete" : "fail");
    write_file(sum, sdoc);
    return rc;
}

/* ------------------------------------------------------------------ */
/* run: drain due tasks from the queue                                 */
/* ------------------------------------------------------------------ */

static int cmd_run(void) {
    ensure_dirs();
    char qpath[PATH_MAX];
    pjoin(qpath, sizeof(qpath), wt_home(), "queue.jsonl");
    FILE *f = fopen(qpath, "r");
    if (!f) {
        printf("watchtower: queue is empty (nothing to run)\n");
        return 0;
    }
    /* Slurp the queue first: executing tasks appends audit lines, not
     * queue lines, but results written during the pass must not change
     * what this pass sees. */
    char **lines = NULL;
    size_t n = 0, capn = 0;
    char buf[LINE_CAP * 3];
    while (fgets(buf, sizeof(buf), f)) {
        if (buf[0] == '\n' || buf[0] == '\0') continue;
        if (n == capn) {
            capn = capn ? capn * 2 : 32;
            lines = realloc(lines, capn * sizeof(*lines));
            if (!lines) { fclose(f); return 1; }
        }
        lines[n++] = strdup(buf);
    }
    fclose(f);

    int ran = 0, blocked = 0, skipped = 0;
    for (size_t i = 0; i < n; i++) {
        char id[FIELD_CAP], tool[FIELD_CAP], gate[FIELD_CAP];
        char payload[LINE_CAP];
        long long due = 0;
        if (!json_get_str(lines[i], "id", id, sizeof(id)) ||
            !json_get_str(lines[i], "tool", tool, sizeof(tool))) {
            skipped++;
            continue;
        }
        if (!json_get_str(lines[i], "gate", gate, sizeof(gate)))
            sprint(gate, sizeof(gate), "none");
        if (!json_get_str(lines[i], "payload", payload, sizeof(payload)))
            payload[0] = '\0';
        if (!json_get_ll(lines[i], "due", &due)) due = 0;
        if (due > now_epoch()) { skipped++; continue; }

        char rdir[PATH_MAX], rname[FIELD_CAP + 8], rpath[PATH_MAX];
        pjoin(rdir, sizeof(rdir), wt_home(), "results");
        sprint(rname, sizeof(rname), "%s.json", id);
        pjoin(rpath, sizeof(rpath), rdir, rname);
        if (file_exists(rpath)) { skipped++; continue; }  /* already done */

        char detail[LINE_CAP];
        tool_t t;
        if (!tool_load(tool, &t)) {
            sprint(detail, sizeof(detail), "id=%s tool=%s reason=unknown-tool",
                     id, tool);
            audit("fail", detail);
            /* record the failure as the result so we do not retry forever */
            char sdoc[LINE_CAP];
            sprint(sdoc, sizeof(sdoc),
                     "{\"id\":\"%s\",\"tool\":\"%s\",\"exit\":-1,"
                     "\"status\":\"fail\",\"error\":\"unknown tool\"}\n",
                     id, tool);
            write_file(rpath, sdoc);
            skipped++;
            continue;
        }

        bool gated = t.gated || strcmp(gate, "human") == 0;
        char adir[PATH_MAX], aname[FIELD_CAP + 8], apath[PATH_MAX];
        pjoin(adir, sizeof(adir), wt_home(), "approvals");
        sprint(aname, sizeof(aname), "%s.ok", id);
        pjoin(apath, sizeof(apath), adir, aname);

        if (gated && !file_exists(apath)) {
            /* THE GATE: no approval artifact -> no execution. Park the
             * task in pending/ exactly once and log the block. */
            char pdir[PATH_MAX], pname[FIELD_CAP + 8], ppath[PATH_MAX];
            pjoin(pdir, sizeof(pdir), wt_home(), "pending");
            sprint(pname, sizeof(pname), "%s.task", id);
            pjoin(ppath, sizeof(ppath), pdir, pname);
            if (!file_exists(ppath)) {
                write_file(ppath, lines[i]);
                sprint(detail, sizeof(detail),
                         "id=%s tool=%s reason=no-approval-artifact", id, tool);
                audit("gate-block", detail);
            }
            blocked++;
            continue;
        }

        sprint(detail, sizeof(detail), "id=%s tool=%s", id, tool);
        audit("dispatch", detail);
        int rc = execute_task(id, &t, payload);
        if (rc == 0) {
            audit("complete", detail);
            ran++;
        } else {
            char fdetail[LINE_CAP];
            sprint(fdetail, sizeof(fdetail), "%s exit=%d", detail, rc);
            audit("fail", fdetail);
            ran++;
        }
        /* a completed gated task leaves the pending area */
        char pdir[PATH_MAX], pname[FIELD_CAP + 8], ppath[PATH_MAX];
        pjoin(pdir, sizeof(pdir), wt_home(), "pending");
        sprint(pname, sizeof(pname), "%s.task", id);
        pjoin(ppath, sizeof(ppath), pdir, pname);
        if (file_exists(ppath)) unlink(ppath);
    }
    for (size_t i = 0; i < n; i++) free(lines[i]);
    free(lines);
    printf("watchtower run: %d executed, %d gate-blocked, %d skipped\n",
           ran, blocked, skipped);
    return 0;
}

/* ------------------------------------------------------------------ */
/* tick: enqueue whatever the scheduler says is due                   */
/* ------------------------------------------------------------------ */

static long long read_stamp(const char *path) {
    FILE *f = fopen(path, "r");
    if (!f) return -1;
    char buf[64] = "";
    if (!fgets(buf, sizeof(buf), f)) { fclose(f); return -1; }
    fclose(f);
    return strtoll(buf, NULL, 10);
}

static int cmd_tick(void) {
    ensure_dirs();
    char jdir[PATH_MAX];
    pjoin(jdir, sizeof(jdir), wt_home(), "jobs.d");
    DIR *d = opendir(jdir);
    if (!d) { printf("watchtower tick: no jobs.d\n"); return 0; }
    int enqueued = 0;
    struct dirent *e;
    long long now = now_epoch();
    while ((e = readdir(d)) != NULL) {
        const char *nm = e->d_name;
        size_t ln = strlen(nm);
        if (ln < 5 || strcmp(nm + ln - 4, ".job") != 0) continue;
        char path[PATH_MAX];
        pjoin(path, sizeof(path), jdir, nm);
        char tool[FIELD_CAP], payload[LINE_CAP], gate[FIELD_CAP];
        char every[64], daily[64];
        if (!kv_get(path, "tool", tool, sizeof(tool))) continue;
        if (!kv_get(path, "payload", payload, sizeof(payload)))
            payload[0] = '\0';
        if (!kv_get(path, "gate", gate, sizeof(gate)))
            sprint(gate, sizeof(gate), "none");
        bool has_every = kv_get(path, "every", every, sizeof(every));
        bool has_daily = kv_get(path, "daily", daily, sizeof(daily));

        char jobname[FIELD_CAP];
        sprint(jobname, sizeof(jobname), "%.*s", (int)(ln - 4), nm);
        char sdir[PATH_MAX], sname[FIELD_CAP + 8], spath[PATH_MAX];
        pjoin(sdir, sizeof(sdir), wt_home(), "state");
        sprint(sname, sizeof(sname), "last-%s", jobname);
        pjoin(spath, sizeof(spath), sdir, sname);
        long long last = read_stamp(spath);

        bool due = false;
        if (has_every) {
            long long mins = strtoll(every, NULL, 10);
            if (mins < 0) mins = 0;
            due = (last < 0) || (now - last >= mins * 60);
        } else if (has_daily) {
            int hh = 0, mm = 0;
            if (sscanf(daily, "%2d:%2d", &hh, &mm) == 2) {
                struct tm tmv;
                time_t t = time(NULL);
                localtime_r(&t, &tmv);
                tmv.tm_hour = hh; tmv.tm_min = mm; tmv.tm_sec = 0;
                long long target = (long long)mktime(&tmv);
                due = (now >= target) && (last < target);
            }
        }
        if (!due) continue;
        char id[128];
        if (do_enqueue(tool, payload, gate, now, id, sizeof(id)) == 0) {
            char buf[64];
            sprint(buf, sizeof(buf), "%lld", now);
            write_file(spath, buf);
            char detail[LINE_CAP];
            sprint(detail, sizeof(detail), "job=%s id=%s tool=%s",
                     jobname, id, tool);
            audit("tick", detail);
            enqueued++;
        }
    }
    closedir(d);
    printf("watchtower tick: %d job(s) enqueued\n", enqueued);
    return 0;
}

/* ------------------------------------------------------------------ */
/* approve / pending: the human side of the gate                       */
/* ------------------------------------------------------------------ */

static int cmd_approve(const char *id) {
    ensure_dirs();
    /* The task must be real: present in the queue. */
    char qpath[PATH_MAX];
    pjoin(qpath, sizeof(qpath), wt_home(), "queue.jsonl");
    FILE *f = fopen(qpath, "r");
    bool known = false;
    if (f) {
        char buf[LINE_CAP * 3], pat[FIELD_CAP + 8];
        sprint(pat, sizeof(pat), "\"id\":\"%s\"", id);
        while (fgets(buf, sizeof(buf), f)) {
            if (strstr(buf, pat)) { known = true; break; }
        }
        fclose(f);
    }
    if (!known) {
        fprintf(stderr, "watchtower: no such task id: %s\n", id);
        return 1;
    }
    char adir[PATH_MAX], aname[FIELD_CAP + 8], apath[PATH_MAX];
    pjoin(adir, sizeof(adir), wt_home(), "approvals");
    sprint(aname, sizeof(aname), "%s.ok", id);
    pjoin(apath, sizeof(apath), adir, aname);
    char ts[64], content[256];
    now_iso(ts, sizeof(ts));
    sprint(content, sizeof(content), "approved %s\n", ts);
    if (write_file(apath, content) != 0) {
        fprintf(stderr, "watchtower: cannot write approval artifact\n");
        return 1;
    }
    char detail[LINE_CAP];
    sprint(detail, sizeof(detail), "id=%s artifact=%s", id, aname);
    audit("approve", detail);
    printf("approved %s — the next `watchtower run` may execute it\n", id);
    return 0;
}

static int cmd_pending(void) {
    ensure_dirs();
    char pdir[PATH_MAX];
    pjoin(pdir, sizeof(pdir), wt_home(), "pending");
    DIR *d = opendir(pdir);
    if (!d) { printf("pending: none\n"); return 0; }
    int count = 0;
    struct dirent *e;
    while ((e = readdir(d)) != NULL) {
        const char *nm = e->d_name;
        size_t ln = strlen(nm);
        if (ln < 6 || strcmp(nm + ln - 5, ".task") != 0) continue;
        char path[PATH_MAX];
        pjoin(path, sizeof(path), pdir, nm);
        FILE *f = fopen(path, "r");
        if (!f) continue;
        char buf[LINE_CAP * 3];
        if (fgets(buf, sizeof(buf), f)) {
            char id[FIELD_CAP], tool[FIELD_CAP];
            if (json_get_str(buf, "id", id, sizeof(id)) &&
                json_get_str(buf, "tool", tool, sizeof(tool))) {
                printf("%s tool=%s (waiting for: watchtower approve %s)\n",
                       id, tool, id);
                count++;
            }
        }
        fclose(f);
    }
    closedir(d);
    if (count == 0) printf("pending: none\n");
    return 0;
}

/* ------------------------------------------------------------------ */
/* doctor: self-check report                                           */
/* ------------------------------------------------------------------ */

static int cmd_doctor(void) {
    int fails = 0, passes = 0;
    printf("watchtower doctor — v%s\n", WT_VERSION);
    printf("home: %s\n", wt_home());

    struct utsname un;
    if (uname(&un) == 0)
        printf("platform: %s %s %s\n", un.sysname, un.release, un.machine);
    printf("C standard: %ldL, compiler: %s\n", __STDC_VERSION__,
#if defined(__clang__)
           "clang " __clang_version__
#elif defined(__GNUC__)
           "gcc " __VERSION__
#else
           "unknown"
#endif
    );

    const char *dirs[] = {"tools.d", "jobs.d", "pending",
                          "approvals", "results", "state"};
    for (size_t i = 0; i < sizeof(dirs) / sizeof(dirs[0]); i++) {
        char p[PATH_MAX];
        pjoin(p, sizeof(p), wt_home(), dirs[i]);
        struct stat st;
        if (stat(p, &st) == 0 && S_ISDIR(st.st_mode)) {
            printf("PASS dir %s\n", dirs[i]);
            passes++;
        } else {
            printf("FAIL dir %s (run: watchtower init)\n", dirs[i]);
            fails++;
        }
    }

    /* queue + audit must be openable for append */
    const char *logs[] = {"queue.jsonl", "audit.log"};
    for (size_t i = 0; i < sizeof(logs) / sizeof(logs[0]); i++) {
        char p[PATH_MAX];
        pjoin(p, sizeof(p), wt_home(), logs[i]);
        FILE *f = fopen(p, "a");
        if (f) {
            fclose(f);
            printf("PASS writable %s\n", logs[i]);
            passes++;
        } else {
            printf("FAIL writable %s: %s\n", logs[i], strerror(errno));
            fails++;
        }
    }

    /* every tool descriptor must parse with a command */
    char tdir[PATH_MAX];
    pjoin(tdir, sizeof(tdir), wt_home(), "tools.d");
    DIR *d = opendir(tdir);
    int ntools = 0;
    if (d) {
        struct dirent *e;
        while ((e = readdir(d)) != NULL) {
            const char *nm = e->d_name;
            size_t ln = strlen(nm);
            if (ln < 6 || strcmp(nm + ln - 5, ".tool") != 0) continue;
            char name[FIELD_CAP];
            sprint(name, sizeof(name), "%.*s", (int)(ln - 5), nm);
            tool_t t;
            if (tool_load(name, &t)) {
                printf("PASS tool %s (gated=%s) — %s\n", t.name,
                       t.gated ? "yes" : "no",
                       t.description[0] ? t.description : "(no description)");
                passes++;
                ntools++;
            } else {
                printf("FAIL tool %s (descriptor missing command=)\n", name);
                fails++;
            }
        }
        closedir(d);
    }
    if (ntools == 0) {
        printf("FAIL no tools found in tools.d\n");
        fails++;
    }

    printf("doctor: %d passed, %d failed — %s\n", passes, fails,
           fails == 0 ? "PASS" : "FAIL");
    return fails == 0 ? 0 : 1;
}

/* ------------------------------------------------------------------ */
/* misc commands                                                       */
/* ------------------------------------------------------------------ */

static int cmd_init(void) {
    ensure_dirs();
    char qpath[PATH_MAX], apath[PATH_MAX];
    pjoin(qpath, sizeof(qpath), wt_home(), "queue.jsonl");
    pjoin(apath, sizeof(apath), wt_home(), "audit.log");
    FILE *f = fopen(qpath, "a");
    if (f) fclose(f);
    f = fopen(apath, "a");
    if (f) fclose(f);
    audit("init", "home ready");
    printf("watchtower home ready at %s\n", wt_home());
    return 0;
}

static int cmd_tools(void) {
    char tdir[PATH_MAX];
    pjoin(tdir, sizeof(tdir), wt_home(), "tools.d");
    DIR *d = opendir(tdir);
    if (!d) { printf("no tools (no tools.d)\n"); return 0; }
    struct dirent *e;
    int n = 0;
    while ((e = readdir(d)) != NULL) {
        const char *nm = e->d_name;
        size_t ln = strlen(nm);
        if (ln < 6 || strcmp(nm + ln - 5, ".tool") != 0) continue;
        char name[FIELD_CAP];
        sprint(name, sizeof(name), "%.*s", (int)(ln - 5), nm);
        tool_t t;
        if (tool_load(name, &t)) {
            printf("%-16s gated=%-3s %s\n", t.name, t.gated ? "yes" : "no",
                   t.description);
            n++;
        }
    }
    closedir(d);
    if (n == 0) printf("no tools found\n");
    return 0;
}

static int cmd_enqueue(int argc, char **argv) {
    /* watchtower enqueue <tool> [payload] [--gate human] */
    if (argc < 1) {
        fprintf(stderr, "usage: watchtower enqueue <tool> [payload] [--gate human]\n");
        return 2;
    }
    ensure_dirs();
    const char *tool = argv[0];
    const char *gate = "none";
    char payload[LINE_CAP] = "";
    size_t off = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--gate") == 0 && i + 1 < argc) {
            gate = argv[++i];
        } else {
            int w = sprint(payload + off, sizeof(payload) - off, "%s%s",
                             off ? " " : "", argv[i]);
            if (w < 0) break;
            off += (size_t)w;
            if (off >= sizeof(payload)) { off = sizeof(payload) - 1; break; }
        }
    }
    tool_t t;
    if (!tool_load(tool, &t)) {
        fprintf(stderr, "watchtower: unknown tool: %s\n", tool);
        return 1;
    }
    char id[128];
    if (do_enqueue(tool, payload, gate, now_epoch(), id, sizeof(id)) != 0)
        return 1;
    printf("%s\n", id);
    return 0;
}

static void usage(FILE *out) {
    fprintf(out,
        "watchtower %s — zero-dependency C11 agent harness\n"
        "usage:\n"
        "  watchtower init                        create the home layout\n"
        "  watchtower doctor                      self-check report\n"
        "  watchtower tools                       list registered tools\n"
        "  watchtower enqueue <tool> [payload] [--gate human]\n"
        "  watchtower run                         drain due tasks (gate enforced)\n"
        "  watchtower tick                        enqueue due scheduled jobs\n"
        "  watchtower pending                     list gate-blocked tasks\n"
        "  watchtower approve <task-id>           write an approval artifact\n"
        "home: $WATCHTOWER_HOME (default .)\n",
        WT_VERSION);
}

int main(int argc, char **argv) {
    if (argc < 2) { usage(stderr); return 2; }
    const char *cmd = argv[1];
    if (strcmp(cmd, "init") == 0) return cmd_init();
    if (strcmp(cmd, "doctor") == 0) return cmd_doctor();
    if (strcmp(cmd, "tools") == 0) { ensure_dirs(); return cmd_tools(); }
    if (strcmp(cmd, "enqueue") == 0) return cmd_enqueue(argc - 2, argv + 2);
    if (strcmp(cmd, "run") == 0) return cmd_run();
    if (strcmp(cmd, "tick") == 0) return cmd_tick();
    if (strcmp(cmd, "pending") == 0) return cmd_pending();
    if (strcmp(cmd, "approve") == 0) {
        if (argc < 3) {
            fprintf(stderr, "usage: watchtower approve <task-id>\n");
            return 2;
        }
        return cmd_approve(argv[2]);
    }
    if (strcmp(cmd, "--help") == 0 || strcmp(cmd, "-h") == 0 ||
        strcmp(cmd, "help") == 0) {
        usage(stdout);
        return 0;
    }
    fprintf(stderr, "watchtower: unknown command: %s\n", cmd);
    usage(stderr);
    return 2;
}
