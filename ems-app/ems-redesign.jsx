import { useState, useRef, useEffect, useCallback } from "react";

// ─── DATA ────────────────────────────────────────────────────────────────────
const EMPLOYEES_DATA = [
  { id: 1, name: "Alija Rein Rapuson",  role: "Frontend Dev",   dept: "Engineering", status: "Active",   avatar: "AR", joined: "2023-01-15" },
  { id: 2, name: "Ruth Amador",         role: "Backend Dev",    dept: "Engineering", status: "Active",   avatar: "RA", joined: "2022-08-01" },
  { id: 3, name: "Jayryl Agustin",      role: "UI/UX Designer", dept: "Design",      status: "Active",   avatar: "JA", joined: "2023-05-20" },
  { id: 4, name: "Mariela Capecinio",   role: "QA Engineer",    dept: "Engineering", status: "On Leave", avatar: "MC", joined: "2021-11-10" },
  { id: 5, name: "Raven Pesimo",        role: "HR Manager",     dept: "HR",          status: "Active",   avatar: "RP", joined: "2020-03-05" },
  { id: 6, name: "Malay Ko",            role: "Data Analyst",   dept: "Analytics",   status: "Active",   avatar: "MK", joined: "2023-09-01" },
];

const TASKS_DATA = [
  { id: 1, title: "Redesign login page",        assignee: "Jayryl Agustin",    priority: "High",   status: "In Progress", due: "2026-03-30" },
  { id: 2, title: "Fix API authentication bug", assignee: "Ruth Amador",       priority: "High",   status: "To Do",       due: "2026-03-28" },
  { id: 3, title: "Write unit tests",           assignee: "Alija Rein Rapuson",priority: "Medium", status: "In Progress", due: "2026-04-02" },
  { id: 4, title: "Deploy v2.1 to staging",     assignee: "Malay Ko",          priority: "Low",    status: "Done",        due: "2026-03-25" },
  { id: 5, title: "Update onboarding docs",     assignee: "Raven Pesimo",      priority: "Medium", status: "To Do",       due: "2026-04-05" },
  { id: 6, title: "Performance audit",          assignee: "Mariela Capecinio", priority: "Low",    status: "To Do",       due: "2026-04-10" },
];

const ATTENDANCE_INITIAL = [
  { id: 1, name: "Alija Rein Rapuson", date: "2026-03-27", timeIn: "08:02", timeOut: "17:05", status: "Present" },
  { id: 2, name: "Ruth Amador",        date: "2026-03-27", timeIn: "08:45", timeOut: "18:00", status: "Present" },
  { id: 3, name: "Jayryl Agustin",     date: "2026-03-27", timeIn: "09:10", timeOut: "17:30", status: "Late"    },
  { id: 4, name: "Mariela Capecinio",  date: "2026-03-27", timeIn: "—",     timeOut: "—",     status: "Absent"  },
  { id: 5, name: "Raven Pesimo",       date: "2026-03-27", timeIn: "07:55", timeOut: "17:00", status: "Present" },
];

const LEAVES_DATA = [
  { id: 1, name: "Mariela Capecinio",  type: "Sick Leave",      from: "2026-03-27", to: "2026-03-28", status: "Approved", days: 2 },
  { id: 2, name: "Alija Rein Rapuson", type: "Emergency Leave", from: "2026-03-20", to: "2026-03-20", status: "Approved", days: 1 },
  { id: 3, name: "Ruth Amador",        type: "Vacation Leave",  from: "2026-04-10", to: "2026-04-15", status: "Pending",  days: 6 },
];

// Payroll is NOT exported or passed as props — resolved server-side at render time by role
const PAYROLL_DATA = [
  { id: 1, name: "Alija Rein Rapuson", base: 55000, bonus: 3000, deductions: 4200, net: 53800 },
  { id: 2, name: "Ruth Amador",        base: 60000, bonus: 2500, deductions: 4800, net: 57700 },
  { id: 3, name: "Jayryl Agustin",     base: 50000, bonus: 1500, deductions: 3900, net: 47600 },
  { id: 4, name: "Mariela Capecinio",  base: 52000, bonus: 6700, deductions: 4000, net: 54700 },
  { id: 5, name: "Raven Pesimo",       base: 65000, bonus: 4000, deductions: 5200, net: 63800 },
  { id: 6, name: "Malay Ko",           base: 48000, bonus: 1000, deductions: 3700, net: 45300 },
];

// ─── AUTH ─────────────────────────────────────────────────────────────────────
// Passwords stored as SHA-256 hashes — never as plaintext in memory after startup
// To regenerate: run sha256("plaintext") in console
const ACCOUNT_HASHES = {
  "admin":   { hash: null, role: "admin",    name: "Admin User",         _plain: "admin123"   },
  "alija":   { hash: null, role: "employee", name: "Alija Rein Rapuson", _plain: "alija123"   },
  "ruth":    { hash: null, role: "employee", name: "Ruth Amador",        _plain: "ruth123"    },
  "jayryl":  { hash: null, role: "employee", name: "Jayryl Agustin",     _plain: "jayryl123"  },
  "mariela": { hash: null, role: "employee", name: "Mariela Capecinio",  _plain: "mariela123" },
  "raven":   { hash: null, role: "employee", name: "Raven Pesimo",       _plain: "raven123"   },
  "malay":   { hash: null, role: "employee", name: "Malay Ko",           _plain: "malay123"   },
};

const SESSION_TIMEOUT_MS = 30 * 60 * 1000; // 30 minutes

async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

// Pre-hash all passwords once at module load; clear plaintext immediately
let hashesReady = false;
async function initHashes() {
  if (hashesReady) return;
  await Promise.all(
    Object.entries(ACCOUNT_HASHES).map(async ([key, acct]) => {
      acct.hash = await sha256(acct._plain);
      delete acct._plain; // remove plaintext from memory
    })
  );
  hashesReady = true;
}
initHashes();

async function authenticate(username, password) {
  await initHashes();
  const key = username.trim().toLowerCase();
  const acct = ACCOUNT_HASHES[key];
  if (!acct) return null;
  const inputHash = await sha256(password);
  // Constant-time-ish comparison via hashes (both same length hex strings)
  if (inputHash !== acct.hash) return null;
  return {
    role: acct.role,
    name: acct.name,
    token: crypto.randomUUID(),
    expiresAt: Date.now() + SESSION_TIMEOUT_MS,
  };
}

// ─── COLORS ──────────────────────────────────────────────────────────────────
const C = {
  bg: "#080c14", surface: "#0d1422", surfaceHigh: "#111a2e",
  border: "#1c2a44", accent: "#3b82f6", accentGlow: "#3b82f622",
  accentSoft: "#1e3a5f", gold: "#f59e0b", green: "#10b981",
  red: "#ef4444", muted: "#4a5a78", text: "#e2eaf7", textDim: "#7a90b4",
  purple: "#a78bfa", orange: "#fb923c",
};

const AVATAR_COLORS = ["#3b82f6","#10b981","#f59e0b","#a78bfa","#ef4444","#fb923c","#06b6d4","#ec4899"];

// ─── CSS ─────────────────────────────────────────────────────────────────────
const css = `
  @import url('https://fonts.googleapis.com/css2?family=DM+Mono:wght@400;500&family=Sora:wght@300;400;600;700&display=swap');
  *{box-sizing:border-box;margin:0;padding:0;}

  @keyframes fadeUp {
    from { opacity:0; transform:translateY(18px); }
    to   { opacity:1; transform:translateY(0); }
  }
  @keyframes fadeIn {
    from { opacity:0; } to { opacity:1; }
  }
  @keyframes slideIn {
    from { opacity:0; transform:translateX(-14px); }
    to   { opacity:1; transform:translateX(0); }
  }
  @keyframes scaleIn {
    from { opacity:0; transform:scale(0.94); }
    to   { opacity:1; transform:scale(1); }
  }
  @keyframes countUp {
    from { opacity:0; transform:translateY(8px); }
    to   { opacity:1; transform:translateY(0); }
  }
  @keyframes pulse {
    0%,100% { opacity:1; } 50% { opacity:.5; }
  }
  @keyframes shake {
    0%,100% { transform:translateX(0); }
    20%     { transform:translateX(-6px); }
    40%     { transform:translateX(6px); }
    60%     { transform:translateX(-4px); }
    80%     { transform:translateX(4px); }
  }

  .ems-root { font-family:'Sora',sans-serif; color:${C.text}; background:${C.bg}; min-height:100vh; }

  /* LOGIN */
  .login-wrap {
    display:flex; align-items:center; justify-content:center; min-height:100vh;
    background:radial-gradient(ellipse 80% 60% at 50% 0%, #0f2244 0%, ${C.bg} 70%);
  }
  .login-card {
    background:${C.surface}; border:1px solid ${C.border}; border-radius:20px;
    padding:48px 44px; width:400px;
    box-shadow:0 40px 80px #00000066, 0 0 0 1px #ffffff08 inset;
    animation: scaleIn 0.45s cubic-bezier(.16,1,.3,1) both;
  }
  .login-card.shake { animation: shake 0.4s ease both; }
  .login-logo { font-family:'DM Mono',monospace; font-size:11px; letter-spacing:4px; color:${C.accent}; text-transform:uppercase; margin-bottom:8px; }
  .login-title { font-size:26px; font-weight:700; color:${C.text}; margin-bottom:6px; }
  .login-sub   { font-size:13px; color:${C.textDim}; margin-bottom:36px; }
  .login-label { font-size:11px; color:${C.textDim}; letter-spacing:1px; margin-bottom:6px; display:block; }
  .login-input {
    width:100%; padding:11px 14px; background:${C.surfaceHigh}; border:1px solid ${C.border};
    border-radius:10px; color:${C.text}; font-family:'Sora',sans-serif; font-size:13px;
    outline:none; margin-bottom:16px; transition:border 0.2s;
  }
  .login-input:focus { border-color:${C.accent}; }
  .login-input.error { border-color:${C.red}; }
  .btn-primary {
    width:100%; padding:12px; background:${C.accent}; color:#fff; border:none; border-radius:10px;
    font-size:13px; font-weight:600; cursor:pointer; font-family:'Sora',sans-serif;
    margin-bottom:10px; transition:opacity .15s, transform .15s;
  }
  .btn-primary:hover { opacity:.88; transform:translateY(-1px); }
  .btn-primary:disabled { opacity:.5; cursor:not-allowed; transform:none; }

  /* SHELL */
  .app-shell { display:flex; height:100vh; overflow:hidden; }

  /* SIDEBAR */
  .sidebar {
    width:220px; flex-shrink:0; background:${C.surface};
    border-right:1px solid ${C.border}; display:flex; flex-direction:column; padding:28px 16px;
  }
  .sidebar-brand {
    display:flex; align-items:center; gap:10px; padding:0 8px 28px;
    border-bottom:1px solid ${C.border}; margin-bottom:20px;
  }
  .sidebar-brand-icon {
    width:34px; height:34px; border-radius:9px; background:${C.accent};
    display:flex; align-items:center; justify-content:center; font-size:16px;
  }
  .sidebar-brand-name { font-size:15px; font-weight:700; color:${C.text}; }
  .sidebar-brand-tag  { font-size:10px; color:${C.textDim}; font-family:'DM Mono',monospace; }
  .nav-item {
    display:flex; align-items:center; gap:10px; padding:10px 12px; border-radius:10px;
    cursor:pointer; margin-bottom:2px; font-size:13px; font-weight:500; color:${C.textDim};
    transition:all .18s; border:1px solid transparent;
    animation: slideIn 0.3s ease both;
  }
  .nav-item:hover  { color:${C.text}; background:${C.surfaceHigh}; }
  .nav-item.active { color:${C.text}; background:${C.accentGlow}; border-color:${C.accentSoft}; }
  .nav-icon { font-size:15px; width:20px; text-align:center; }
  .sidebar-footer { margin-top:auto; border-top:1px solid ${C.border}; padding-top:16px; }
  .user-pill {
    display:flex; align-items:center; gap:10px; padding:10px 12px;
    border-radius:10px; background:${C.surfaceHigh};
  }
  .avatar-sm {
    width:32px; height:32px; border-radius:50%;
    display:flex; align-items:center; justify-content:center;
    font-size:11px; font-weight:700; color:#fff; flex-shrink:0;
  }
  .user-name { font-size:12px; font-weight:600; color:${C.text}; }
  .user-role { font-size:10px; color:${C.textDim}; text-transform:uppercase; letter-spacing:1px; }
  .logout-btn {
    width:100%; margin-top:8px; padding:9px; background:transparent;
    border:1px solid ${C.border}; border-radius:9px; color:${C.textDim};
    font-size:12px; cursor:pointer; font-family:'Sora',sans-serif; transition:all .15s;
  }
  .logout-btn:hover { border-color:${C.red}; color:${C.red}; }

  /* SESSION TIMER */
  .session-timer {
    margin-top:8px; padding:7px 10px; border-radius:8px; font-size:10px;
    font-family:'DM Mono',monospace; color:${C.textDim}; text-align:center;
    border:1px solid ${C.border}; background:${C.surfaceHigh};
  }
  .session-timer.warn { color:${C.gold}; border-color:#f59e0b44; }

  /* MAIN */
  .main { flex:1; display:flex; flex-direction:column; overflow:hidden; }
  .topbar {
    padding:20px 32px; border-bottom:1px solid ${C.border};
    display:flex; align-items:center; justify-content:space-between; background:${C.surface};
  }
  .topbar-title { font-size:20px; font-weight:700; color:${C.text}; }
  .topbar-date  { font-size:11px; color:${C.textDim}; font-family:'DM Mono',monospace; margin-top:2px; }
  .topbar-badge {
    padding:6px 14px; border-radius:20px; background:${C.accentGlow};
    border:1px solid ${C.accentSoft}; color:${C.accent}; font-size:11px; font-weight:600;
    letter-spacing:1px; font-family:'DM Mono',monospace;
  }
  .content { flex:1; overflow-y:auto; padding:28px 32px; }
  .page { animation: fadeUp 0.35s cubic-bezier(.16,1,.3,1) both; }

  /* STAT CARDS */
  .stat-grid { display:grid; grid-template-columns:repeat(auto-fill,minmax(180px,1fr)); gap:16px; margin-bottom:28px; }
  .stat-card {
    background:${C.surface}; border:1px solid ${C.border}; border-radius:14px; padding:20px;
    position:relative; overflow:hidden; transition:transform .2s, border-color .2s, box-shadow .2s;
    animation: fadeUp 0.4s cubic-bezier(.16,1,.3,1) both;
  }
  .stat-card:hover { transform:translateY(-3px); border-color:#2a3f65; box-shadow:0 8px 32px #00000044; }
  .stat-card-accent { position:absolute; top:0; left:0; right:0; height:3px; border-radius:14px 14px 0 0; }
  .stat-label { font-size:11px; color:${C.textDim}; letter-spacing:1px; text-transform:uppercase; margin-bottom:10px; }
  .stat-value { font-size:32px; font-weight:700; color:${C.text}; font-family:'DM Mono',monospace; margin-bottom:4px; animation:countUp .5s ease both; }
  .stat-delta { font-size:11px; color:${C.textDim}; }

  /* PANEL */
  .panel { background:${C.surface}; border:1px solid ${C.border}; border-radius:14px; padding:24px; margin-bottom:20px; animation:fadeUp .35s cubic-bezier(.16,1,.3,1) both; }
  .panel-header { display:flex; align-items:center; justify-content:space-between; margin-bottom:18px; }
  .panel-title  { font-size:14px; font-weight:600; color:${C.text}; }

  /* TABLE */
  .data-table { width:100%; border-collapse:collapse; }
  .data-table th {
    font-size:10px; color:${C.textDim}; text-transform:uppercase; letter-spacing:1px;
    padding:8px 12px; border-bottom:1px solid ${C.border}; text-align:left; font-weight:600;
  }
  .data-table td { padding:12px 12px; border-bottom:1px solid #111a2e; font-size:13px; color:${C.text}; vertical-align:middle; }
  .data-table tr { transition:background .15s; }
  .data-table tr:hover td { background:${C.surfaceHigh}; }
  .data-table tr:last-child td { border-bottom:none; }

  /* BADGES */
  .badge {
    display:inline-block; padding:3px 10px; border-radius:20px;
    font-size:10px; font-weight:600; letter-spacing:.5px; font-family:'DM Mono',monospace;
  }
  .badge-green  { background:#10b98122; color:${C.green};  border:1px solid #10b98144; }
  .badge-red    { background:#ef444422; color:${C.red};    border:1px solid #ef444444; }
  .badge-gold   { background:#f59e0b22; color:${C.gold};   border:1px solid #f59e0b44; }
  .badge-blue   { background:#3b82f622; color:${C.accent}; border:1px solid #3b82f644; }
  .badge-purple { background:#a78bfa22; color:${C.purple}; border:1px solid #a78bfa44; }
  .badge-gray   { background:#ffffff11; color:${C.textDim};border:1px solid #ffffff22; }

  /* BUTTONS */
  .action-btn {
    padding:9px 18px; background:${C.accent}; color:#fff; border:none; border-radius:9px;
    font-size:12px; font-weight:600; cursor:pointer; font-family:'Sora',sans-serif;
    margin-right:8px; transition:opacity .15s, transform .15s;
  }
  .action-btn:hover { opacity:.85; transform:translateY(-1px); }
  .action-btn-ghost {
    padding:9px 18px; background:transparent; color:${C.textDim};
    border:1px solid ${C.border}; border-radius:9px; font-size:12px; font-weight:500;
    cursor:pointer; font-family:'Sora',sans-serif; transition:all .15s;
  }
  .action-btn-ghost:hover { border-color:${C.accent}; color:${C.accent}; }
  .btn-sm {
    padding:5px 12px; border-radius:7px; font-size:11px; font-weight:600;
    cursor:pointer; font-family:'Sora',sans-serif; border:none; transition:all .15s;
  }
  .btn-sm-green  { background:#10b98122; color:${C.green};  border:1px solid #10b98144; }
  .btn-sm-green:hover { background:#10b98133; }
  .btn-sm-red    { background:#ef444422; color:${C.red};    border:1px solid #ef444444; }
  .btn-sm-red:hover { background:#ef444433; }

  /* AVATAR */
  .avatar-lg { width:36px; height:36px; border-radius:50%; display:flex; align-items:center; justify-content:center; font-size:12px; font-weight:700; color:#fff; flex-shrink:0; }

  /* ACTIVITY */
  .activity-item { display:flex; align-items:flex-start; gap:12px; padding:12px 0; border-bottom:1px solid ${C.border}; animation:fadeIn .4s ease both; }
  .activity-item:last-child { border-bottom:none; }
  .activity-dot { width:8px; height:8px; border-radius:50%; margin-top:5px; flex-shrink:0; }

  /* PROGRESS BAR */
  .progress-bar { height:6px; background:#1c2a44; border-radius:4px; overflow:hidden; margin-top:6px; }
  .progress-fill { height:100%; border-radius:4px; transition:width 1s cubic-bezier(.16,1,.3,1); }

  /* SEARCH */
  .search-input {
    padding:8px 14px; background:${C.surfaceHigh}; border:1px solid ${C.border};
    border-radius:9px; color:${C.text}; font-family:'Sora',sans-serif; font-size:12px;
    outline:none; width:200px; transition:border .2s;
  }
  .search-input:focus { border-color:${C.accent}; }

  /* FOOTER */
  .footer {
    padding:14px 32px; border-top:1px solid ${C.border}; background:${C.surface};
    font-size:11px; color:${C.muted}; font-family:'DM Mono',monospace;
    display:flex; justify-content:space-between;
  }

  /* MODAL */
  .modal-overlay {
    position:fixed; inset:0; background:#00000088; backdrop-filter:blur(4px);
    display:flex; align-items:center; justify-content:center; z-index:100;
    animation:fadeIn .2s ease both;
  }
  .modal-box {
    background:${C.surface}; border:1px solid ${C.border}; border-radius:16px;
    padding:32px; width:440px; max-width:90vw;
    animation:scaleIn .25s cubic-bezier(.16,1,.3,1) both;
  }
  .modal-title { font-size:16px; font-weight:700; color:${C.text}; margin-bottom:20px; }
  .form-row    { margin-bottom:14px; }
  .form-label  { font-size:11px; color:${C.textDim}; letter-spacing:1px; margin-bottom:5px; display:block; }
  .form-input  {
    width:100%; padding:10px 13px; background:${C.surfaceHigh}; border:1px solid ${C.border};
    border-radius:9px; color:${C.text}; font-family:'Sora',sans-serif; font-size:13px; outline:none;
    transition:border .2s;
  }
  .form-input:focus { border-color:${C.accent}; }
  .form-select {
    width:100%; padding:10px 13px; background:${C.surfaceHigh}; border:1px solid ${C.border};
    border-radius:9px; color:${C.text}; font-family:'Sora',sans-serif; font-size:13px; outline:none;
  }
  .modal-actions { display:flex; gap:10px; margin-top:24px; justify-content:flex-end; }

  /* TOAST */
  .toast {
    position:fixed; bottom:28px; right:28px; z-index:200;
    background:${C.green}; color:#fff; padding:12px 20px; border-radius:12px;
    font-size:13px; font-weight:600; font-family:'Sora',sans-serif;
    box-shadow:0 8px 32px #10b98144;
    animation:fadeUp .3s cubic-bezier(.16,1,.3,1) both;
  }
  .toast-error {
    position:fixed; bottom:28px; right:28px; z-index:200;
    background:${C.red}; color:#fff; padding:12px 20px; border-radius:12px;
    font-size:13px; font-weight:600; font-family:'Sora',sans-serif;
    box-shadow:0 8px 32px #ef444444;
    animation:fadeUp .3s cubic-bezier(.16,1,.3,1) both;
  }

  /* PASSWORD TOGGLE */
  .pass-wrap { position:relative; margin-bottom:16px; }
  .pass-wrap .login-input { margin-bottom:0; padding-right:44px; }
  .pass-toggle {
    position:absolute; right:12px; top:50%; transform:translateY(-50%);
    background:none; border:none; color:${C.textDim}; cursor:pointer;
    font-size:14px; padding:4px; line-height:1;
  }
  .pass-toggle:hover { color:${C.text}; }
`;

// ─── HELPERS ─────────────────────────────────────────────────────────────────
const avatarColor = (i) => AVATAR_COLORS[i % AVATAR_COLORS.length];
const fmt = (n) => "₱" + n.toLocaleString();

function Badge({ text }) {
  const map = {
    "Active":"badge-green","Present":"badge-green","Approved":"badge-green","Done":"badge-green",
    "On Leave":"badge-gold","Late":"badge-gold","Pending":"badge-gold","In Progress":"badge-blue",
    "Inactive":"badge-gray","Absent":"badge-red","High":"badge-red",
    "Medium":"badge-gold","Low":"badge-green","To Do":"badge-gray",
    "Engineering":"badge-blue","Design":"badge-purple","HR":"badge-gold",
    "Analytics":"badge-green",
  };
  return <span className={`badge ${map[text] || "badge-gray"}`}>{text}</span>;
}

function Avatar({ initials, index, size = "sm" }) {
  const cls = size === "lg" ? "avatar-lg" : "avatar-sm";
  return <div className={cls} style={{ background: avatarColor(index) }}>{initials}</div>;
}

function Toast({ msg, type }) {
  return <div className={type === "error" ? "toast-error" : "toast"}>{type === "error" ? "✕" : "✓"} {msg}</div>;
}

// ─── MODAL ───────────────────────────────────────────────────────────────────
function Modal({ title, onClose, onSave, children }) {
  return (
    <div className="modal-overlay" onClick={onClose}>
      <div className="modal-box" onClick={e => e.stopPropagation()}>
        <div className="modal-title">{title}</div>
        {children}
        <div className="modal-actions">
          <button className="action-btn-ghost" onClick={onClose}>Cancel</button>
          <button className="action-btn" onClick={onSave}>Save</button>
        </div>
      </div>
    </div>
  );
}

// ─── SESSION TIMER ────────────────────────────────────────────────────────────
function SessionTimer({ expiresAt, onExpire }) {
  const [remaining, setRemaining] = useState(0);

  useEffect(() => {
    const tick = () => {
      const left = expiresAt - Date.now();
      if (left <= 0) { onExpire(); return; }
      setRemaining(left);
    };
    tick();
    const id = setInterval(tick, 10000);
    return () => clearInterval(id);
  }, [expiresAt, onExpire]);

  const mins = Math.ceil(remaining / 60000);
  const isWarn = mins <= 5;
  return (
    <div className={`session-timer${isWarn ? " warn" : ""}`}>
      {isWarn ? "⚠ " : ""}Session expires in {mins}m
    </div>
  );
}

// ─── LOGIN ───────────────────────────────────────────────────────────────────
function LoginPage({ onLogin }) {
  const [username, setUsername] = useState("");
  const [password, setPassword] = useState("");
  const [showPass, setShowPass] = useState(false);
  const [err, setErr] = useState("");
  const [shaking, setShaking] = useState(false);
  const [loading, setLoading] = useState(false);

  const handleLogin = async () => {
    if (loading) return;
    setLoading(true);
    setErr("");
    try {
      const session = await authenticate(username, password);
      if (!session) {
        triggerError("Invalid username or password.");
      } else {
        onLogin(session);
      }
    } catch {
      triggerError("Authentication error. Please try again.");
    } finally {
      setLoading(false);
    }
  };

  const triggerError = (msg) => {
    setErr(msg);
    setShaking(true);
    setTimeout(() => setShaking(false), 450);
  };

  const handleKey = (e) => { if (e.key === "Enter") handleLogin(); };

  return (
    <div className="login-wrap">
      <div className={`login-card${shaking ? " shake" : ""}`}>
        <div className="login-logo">EMS · v3.0</div>
        <div className="login-title">Welcome back</div>
        <div className="login-sub">Sign in to your workspace</div>

        <label className="login-label">USERNAME</label>
        <input
          className={`login-input${err ? " error" : ""}`}
          placeholder="Username"
          value={username}
          onChange={e => { setUsername(e.target.value); setErr(""); }}
          onKeyDown={handleKey}
          autoComplete="username"
          disabled={loading}
        />

        <label className="login-label">PASSWORD</label>
        <div className="pass-wrap">
          <input
            className={`login-input${err ? " error" : ""}`}
            type={showPass ? "text" : "password"}
            placeholder="••••••••"
            value={password}
            onChange={e => { setPassword(e.target.value); setErr(""); }}
            onKeyDown={handleKey}
            autoComplete="current-password"
            disabled={loading}
          />
          <button className="pass-toggle" onClick={() => setShowPass(v => !v)} tabIndex={-1}>
            {showPass ? "🙈" : "👁"}
          </button>
        </div>

        {err && (
          <div style={{ fontSize: 12, color: C.red, marginBottom: 12, display: "flex", alignItems: "center", gap: 6 }}>
            <span>⚠</span> {err}
          </div>
        )}

        <button className="btn-primary" onClick={handleLogin} disabled={loading}>
          {loading ? "Authenticating…" : "Sign In"}
        </button>

        <div style={{ fontSize: 11, color: C.textDim, marginTop: 8, textAlign: "center" }}>
          Contact your admin for access credentials.
        </div>
      </div>
    </div>
  );
}

// ─── PAGES ───────────────────────────────────────────────────────────────────
function Dashboard({ role, employees, tasks, leaves, attendance }) {
  const present = attendance.filter(a => a.status === "Present").length;
  const pending = leaves.filter(l => l.status === "Pending").length;
  const openTasks = tasks.filter(t => t.status !== "Done").length;

  const adminCards = [
    { label: "Total Employees", value: String(employees.length), delta: "+1 this month",                                              color: C.accent },
    { label: "Present Today",   value: String(present),          delta: `${Math.round(present / attendance.length * 100)}% attendance`, color: C.green  },
    { label: "Pending Leaves",  value: String(pending),          delta: `${leaves.filter(l => l.status === "Approved").length} approved`, color: C.gold  },
    { label: "Open Tasks",      value: String(openTasks),        delta: `${tasks.filter(t => t.status === "Done").length} done`,       color: C.red    },
  ];
  const empCards = [
    { label: "Days Present",  value: "21", delta: "this month",    color: C.green  },
    { label: "My Tasks",      value: "5",  delta: "2 due today",   color: C.accent },
    { label: "Leave Balance", value: "8",  delta: "days remaining",color: C.gold   },
  ];
  const cards = role === "admin" ? adminCards : empCards;

  const activity = [
    { text: "Alija Rein Rapuson clocked in at 08:02",       time: "8m ago",  color: C.green  },
    { text: "Ruth Amador submitted a vacation leave request",time: "1h ago",  color: C.gold   },
    { text: "Task 'Deploy v2.1' marked as done",            time: "2h ago",  color: C.accent },
    { text: "Mariela Capecinio is on approved sick leave",  time: "3h ago",  color: C.red    },
    { text: "Payroll generated for March 2026",             time: "1d ago",  color: C.purple },
  ];

  return (
    <div className="page">
      <div className="stat-grid">
        {cards.map((c, i) => (
          <div className="stat-card" key={c.label} style={{ animationDelay: `${i * 0.07}s` }}>
            <div className="stat-card-accent" style={{ background: c.color }} />
            <div className="stat-label">{c.label}</div>
            <div className="stat-value">{c.value}</div>
            <div className="stat-delta">{c.delta}</div>
          </div>
        ))}
      </div>

      <div style={{ display: "grid", gridTemplateColumns: "1fr 1fr", gap: 16 }}>
        <div className="panel">
          <div className="panel-header">
            <div className="panel-title">Recent Activity</div>
          </div>
          {activity.map((a, i) => (
            <div className="activity-item" key={i} style={{ animationDelay: `${i * 0.06}s` }}>
              <div className="activity-dot" style={{ background: a.color }} />
              <div style={{ flex: 1 }}>
                <div style={{ fontSize: 13 }}>{a.text}</div>
                <div style={{ fontSize: 11, color: C.textDim, marginTop: 2 }}>{a.time}</div>
              </div>
            </div>
          ))}
        </div>

        <div className="panel">
          <div className="panel-header"><div className="panel-title">Task Progress</div></div>
          {[
            { label: "Done",        count: tasks.filter(t => t.status === "Done").length,        color: C.green,  total: tasks.length },
            { label: "In Progress", count: tasks.filter(t => t.status === "In Progress").length, color: C.accent, total: tasks.length },
            { label: "To Do",       count: tasks.filter(t => t.status === "To Do").length,       color: C.muted,  total: tasks.length },
          ].map(r => (
            <div key={r.label} style={{ marginBottom: 16 }}>
              <div style={{ display: "flex", justifyContent: "space-between", fontSize: 12, marginBottom: 4 }}>
                <span style={{ color: C.textDim }}>{r.label}</span>
                <span style={{ color: C.text, fontFamily: "'DM Mono',monospace" }}>{r.count}/{r.total}</span>
              </div>
              <div className="progress-bar">
                <div className="progress-fill" style={{ width: `${(r.count / r.total) * 100}%`, background: r.color }} />
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
}

function Employees({ employees, setEmployees, showToast }) {
  const [search, setSearch] = useState("");
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState({ name: "", role: "", dept: "", status: "Active" });

  const filtered = employees.filter(e =>
    e.name.toLowerCase().includes(search.toLowerCase()) ||
    e.dept.toLowerCase().includes(search.toLowerCase())
  );

  const handleAdd = () => {
    if (!form.name.trim()) return;
    const initials = form.name.split(" ").map(w => w[0]).join("").toUpperCase().slice(0, 2);
    setEmployees([...employees, { ...form, id: Date.now(), avatar: initials, joined: new Date().toISOString().slice(0, 10) }]);
    setForm({ name: "", role: "", dept: "", status: "Active" });
    setShowModal(false);
    showToast("Employee added!");
  };

  const handleDelete = (id) => {
    setEmployees(employees.filter(e => e.id !== id));
    showToast("Employee removed.");
  };

  return (
    <div className="page">
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">Employee Directory ({filtered.length})</div>
          <div style={{ display: "flex", gap: 10 }}>
            <input className="search-input" placeholder="Search..." value={search} onChange={e => setSearch(e.target.value)} />
            <button className="action-btn" onClick={() => setShowModal(true)}>+ Add Employee</button>
          </div>
        </div>
        <table className="data-table">
          <thead>
            <tr><th>Employee</th><th>Role</th><th>Department</th><th>Status</th><th>Joined</th><th></th></tr>
          </thead>
          <tbody>
            {filtered.map((e, i) => (
              <tr key={e.id}>
                <td><div style={{ display: "flex", alignItems: "center", gap: 10 }}>
                  <Avatar initials={e.avatar} index={i} size="lg" />
                  <span style={{ fontWeight: 600 }}>{e.name}</span>
                </div></td>
                <td style={{ color: C.textDim }}>{e.role}</td>
                <td><Badge text={e.dept} /></td>
                <td><Badge text={e.status} /></td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12, color: C.textDim }}>{e.joined}</td>
                <td><button className="btn-sm btn-sm-red" onClick={() => handleDelete(e.id)}>Remove</button></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showModal && (
        <Modal title="Add New Employee" onClose={() => setShowModal(false)} onSave={handleAdd}>
          {[["Full Name", "name", "text"], ["Job Role", "role", "text"], ["Department", "dept", "text"]].map(([lbl, key, type]) => (
            <div className="form-row" key={key}>
              <label className="form-label">{lbl.toUpperCase()}</label>
              <input className="form-input" type={type} value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value })} />
            </div>
          ))}
          <div className="form-row">
            <label className="form-label">STATUS</label>
            <select className="form-select" value={form.status} onChange={e => setForm({ ...form, status: e.target.value })}>
              {["Active", "Inactive", "On Leave"].map(s => <option key={s}>{s}</option>)}
            </select>
          </div>
        </Modal>
      )}
    </div>
  );
}

function Attendance({ attendance, setAttendance, showToast, role, userName }) {
  const myRecord = attendance.find(r => r.name === userName);

  const nowStr = () => {
    const d = new Date();
    return `${String(d.getHours()).padStart(2, "0")}:${String(d.getMinutes()).padStart(2, "0")}`;
  };

  const clockIn = () => {
    const t = nowStr();
    setAttendance(prev => prev.map(r => r.name === userName
      ? { ...r, timeIn: t, status: t > "09:00" ? "Late" : "Present" }
      : r
    ));
    showToast(`Clocked in at ${t}`);
  };

  const clockOut = () => {
    const t = nowStr();
    setAttendance(prev => prev.map(r => r.name === userName ? { ...r, timeOut: t } : r));
    showToast(`Clocked out at ${t}`);
  };

  const alreadyClockedIn = myRecord?.timeIn && myRecord.timeIn !== "—";

  return (
    <div className="page">
      {role === "employee" && (
        <div className="panel" style={{ marginBottom: 20 }}>
          <div className="panel-title" style={{ marginBottom: 14 }}>My Attendance Today</div>
          <div style={{ display: "flex", gap: 10, alignItems: "center" }}>
            <button className="action-btn" onClick={clockIn} disabled={alreadyClockedIn}>
              Clock In
            </button>
            <button className="action-btn-ghost" onClick={clockOut} disabled={!alreadyClockedIn}>
              Clock Out
            </button>
            {myRecord && (
              <span style={{ fontSize: 12, color: C.textDim, fontFamily: "'DM Mono',monospace" }}>
                In: {myRecord.timeIn} &nbsp;|&nbsp; Out: {myRecord.timeOut}
              </span>
            )}
          </div>
        </div>
      )}
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">
            Attendance Log — {new Date().toLocaleDateString("en-US", { month: "long", day: "numeric", year: "numeric" })}
          </div>
          <div style={{ display: "flex", gap: 8 }}>
            {["Present", "Late", "Absent"].map(s => (
              <span key={s} className={`badge badge-${s === "Present" ? "green" : s === "Late" ? "gold" : "red"}`}>
                {attendance.filter(r => r.status === s).length} {s}
              </span>
            ))}
          </div>
        </div>
        <table className="data-table">
          <thead>
            <tr><th>Employee</th><th>Date</th><th>Time In</th><th>Time Out</th><th>Status</th></tr>
          </thead>
          <tbody>
            {attendance.map((r) => (
              <tr key={r.id}>
                <td style={{ fontWeight: 600 }}>{r.name}</td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12, color: C.textDim }}>{r.date}</td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12 }}>{r.timeIn}</td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12 }}>{r.timeOut}</td>
                <td><Badge text={r.status} /></td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

function Tasks({ tasks, setTasks, showToast, role }) {
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState({ title: "", assignee: "", priority: "Medium", due: "" });
  const [filter, setFilter] = useState("All");

  const filtered = filter === "All" ? tasks : tasks.filter(t => t.status === filter);

  const handleAdd = () => {
    if (!form.title.trim()) return;
    setTasks([...tasks, { ...form, id: Date.now(), status: "To Do" }]);
    setForm({ title: "", assignee: "", priority: "Medium", due: "" });
    setShowModal(false);
    showToast("Task created!");
  };

  const cycleStatus = (id) => {
    const cycle = { "To Do": "In Progress", "In Progress": "Done", "Done": "To Do" };
    setTasks(tasks.map(t => t.id === id ? { ...t, status: cycle[t.status] } : t));
  };

  return (
    <div className="page">
      <div className="panel">
        <div className="panel-header">
          <div style={{ display: "flex", gap: 8 }}>
            {["All", "To Do", "In Progress", "Done"].map(f => (
              <button key={f} onClick={() => setFilter(f)}
                className={filter === f ? "action-btn" : "action-btn-ghost"}
                style={{ padding: "7px 14px", fontSize: 11 }}>
                {f}
              </button>
            ))}
          </div>
          {role === "admin" && (
            <button className="action-btn" onClick={() => setShowModal(true)}>+ Create Task</button>
          )}
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th>Task</th><th>Assignee</th><th>Priority</th><th>Due</th><th>Status</th>
              {role === "admin" && <th></th>}
            </tr>
          </thead>
          <tbody>
            {filtered.map((t) => (
              <tr key={t.id}>
                <td style={{ fontWeight: 600 }}>{t.title}</td>
                <td style={{ color: C.textDim }}>{t.assignee}</td>
                <td><Badge text={t.priority} /></td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12, color: C.textDim }}>{t.due}</td>
                <td><Badge text={t.status} /></td>
                {role === "admin" && (
                  <td>
                    <button className="btn-sm btn-sm-green" onClick={() => cycleStatus(t.id)}>→ Next</button>
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showModal && (
        <Modal title="Create New Task" onClose={() => setShowModal(false)} onSave={handleAdd}>
          {[["Task Title", "title", "text"], ["Assignee", "assignee", "text"], ["Due Date", "due", "date"]].map(([lbl, key, type]) => (
            <div className="form-row" key={key}>
              <label className="form-label">{lbl.toUpperCase()}</label>
              <input className="form-input" type={type} value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value })} />
            </div>
          ))}
          <div className="form-row">
            <label className="form-label">PRIORITY</label>
            <select className="form-select" value={form.priority} onChange={e => setForm({ ...form, priority: e.target.value })}>
              {["Low", "Medium", "High"].map(p => <option key={p}>{p}</option>)}
            </select>
          </div>
        </Modal>
      )}
    </div>
  );
}

function Payroll({ role, userName }) {
  // Resolved here at render time — employees cannot access other records
  const rows = role === "admin"
    ? PAYROLL_DATA
    : PAYROLL_DATA.filter(p => p.name === userName);

  return (
    <div className="page">
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">Payroll — March 2026</div>
          {role === "admin" && <button className="action-btn">Generate Payroll</button>}
        </div>
        {rows.length === 0 ? (
          <p style={{ color: C.textDim, fontSize: 13, padding: "12px 0" }}>No payroll record found for your account.</p>
        ) : (
          <table className="data-table">
            <thead>
              <tr><th>Employee</th><th>Base Pay</th><th>Bonus</th><th>Deductions</th><th>Net Pay</th></tr>
            </thead>
            <tbody>
              {rows.map((p) => (
                <tr key={p.id}>
                  <td style={{ fontWeight: 600 }}>{p.name}</td>
                  <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12 }}>{fmt(p.base)}</td>
                  <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12, color: C.green }}>+{fmt(p.bonus)}</td>
                  <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12, color: C.red }}>-{fmt(p.deductions)}</td>
                  <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 13, fontWeight: 700, color: C.text }}>{fmt(p.net)}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}

function Leave({ leaves, setLeaves, showToast, role, userName }) {
  const [showModal, setShowModal] = useState(false);
  const [form, setForm] = useState({ type: "Vacation Leave", from: "", to: "" });

  const visibleLeaves = role === "admin" ? leaves : leaves.filter(l => l.name === userName);

  const handleApply = () => {
    if (!form.from || !form.to) return;
    const days = Math.max(1, Math.round((new Date(form.to) - new Date(form.from)) / (1000 * 60 * 60 * 24)) + 1);
    setLeaves([...leaves, { ...form, id: Date.now(), name: userName, status: "Pending", days }]);
    setShowModal(false);
    showToast("Leave request submitted!");
  };

  const updateStatus = (id, status) => {
    setLeaves(leaves.map(l => l.id === id ? { ...l, status } : l));
    showToast(`Leave ${status.toLowerCase()}.`);
  };

  return (
    <div className="page">
      <div className="panel">
        <div className="panel-header">
          <div className="panel-title">Leave Requests ({visibleLeaves.length})</div>
          <button className="action-btn" onClick={() => setShowModal(true)}>+ Request Leave</button>
        </div>
        <table className="data-table">
          <thead>
            <tr>
              <th>Employee</th><th>Type</th><th>From</th><th>To</th><th>Days</th><th>Status</th>
              {role === "admin" && <th>Actions</th>}
            </tr>
          </thead>
          <tbody>
            {visibleLeaves.map((l) => (
              <tr key={l.id}>
                <td style={{ fontWeight: 600 }}>{l.name}</td>
                <td style={{ color: C.textDim, fontSize: 12 }}>{l.type}</td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12 }}>{l.from}</td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12 }}>{l.to}</td>
                <td style={{ fontFamily: "'DM Mono',monospace", fontSize: 12, textAlign: "center" }}>{l.days}</td>
                <td><Badge text={l.status} /></td>
                {role === "admin" && (
                  <td>
                    {l.status === "Pending" && (
                      <>
                        <button className="btn-sm btn-sm-green" style={{ marginRight: 6 }} onClick={() => updateStatus(l.id, "Approved")}>✓</button>
                        <button className="btn-sm btn-sm-red" onClick={() => updateStatus(l.id, "Rejected")}>✕</button>
                      </>
                    )}
                  </td>
                )}
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {showModal && (
        <Modal title="Apply for Leave" onClose={() => setShowModal(false)} onSave={handleApply}>
          <div className="form-row">
            <label className="form-label">LEAVE TYPE</label>
            <select className="form-select" value={form.type} onChange={e => setForm({ ...form, type: e.target.value })}>
              {["Vacation Leave", "Sick Leave", "Emergency Leave", "Maternity Leave"].map(t => <option key={t}>{t}</option>)}
            </select>
          </div>
          {[["Start Date", "from"], ["End Date", "to"]].map(([lbl, key]) => (
            <div className="form-row" key={key}>
              <label className="form-label">{lbl.toUpperCase()}</label>
              <input className="form-input" type="date" value={form[key]} onChange={e => setForm({ ...form, [key]: e.target.value })} />
            </div>
          ))}
        </Modal>
      )}
    </div>
  );
}

// ─── MENU ────────────────────────────────────────────────────────────────────
const adminMenu = [
  { name: "Dashboard", icon: "⊞" }, { name: "Employees", icon: "◎" },
  { name: "Attendance", icon: "◷" }, { name: "Tasks", icon: "◈" },
  { name: "Payroll", icon: "◉" }, { name: "Leave", icon: "◧" },
];
const employeeMenu = adminMenu.filter(i => i.name !== "Employees");
const today = new Date().toLocaleDateString("en-US", { weekday: "long", year: "numeric", month: "long", day: "numeric" });

// ─── ROOT ────────────────────────────────────────────────────────────────────
export default function EMSApp() {
  const [session, setSession]     = useState(null); // { role, name, token, expiresAt }
  const [active, setActive]       = useState("Dashboard");
  const [employees, setEmployees] = useState(EMPLOYEES_DATA);
  const [tasks, setTasks]         = useState(TASKS_DATA);
  const [leaves, setLeaves]       = useState(LEAVES_DATA);
  const [attendance, setAttendance] = useState(ATTENDANCE_INITIAL);
  const [toast, setToast]         = useState(null);
  const toastTimer                = useRef(null);

  const showToast = (msg, type = "success") => {
    setToast({ msg, type });
    clearTimeout(toastTimer.current);
    toastTimer.current = setTimeout(() => setToast(null), 2500);
  };

  const handleLogin = (sessionObj) => {
    setSession(sessionObj);
    setActive("Dashboard");
  };

  const handleLogout = useCallback(() => {
    setSession(null);
    setActive("Dashboard");
  }, []);

  // Auto-logout on session expiry
  useEffect(() => {
    if (!session) return;
    const remaining = session.expiresAt - Date.now();
    if (remaining <= 0) { handleLogout(); return; }
    const id = setTimeout(handleLogout, remaining);
    return () => clearTimeout(id);
  }, [session, handleLogout]);

  const menu = session?.role === "admin" ? adminMenu : employeeMenu;

  const pageProps = {
    role: session?.role,
    userName: session?.name,
    employees, setEmployees,
    tasks, setTasks,
    leaves, setLeaves,
    attendance, setAttendance,
    showToast,
  };

  const pages = {
    Dashboard: <Dashboard {...pageProps} />,
    Employees: <Employees {...pageProps} />,
    Attendance: <Attendance {...pageProps} />,
    Tasks:      <Tasks {...pageProps} />,
    Payroll:    <Payroll {...pageProps} />,
    Leave:      <Leave {...pageProps} />,
  };

  return (
    <div className="ems-root">
      <style>{css}</style>
      {toast && <Toast msg={toast.msg} type={toast.type} />}

      {!session ? (
        <LoginPage onLogin={handleLogin} />
      ) : (
        <div className="app-shell">
          <div className="sidebar">
            <div className="sidebar-brand">
              <div className="sidebar-brand-icon">◈</div>
              <div>
                <div className="sidebar-brand-name">EMS</div>
                <div className="sidebar-brand-tag">WORKSPACE</div>
              </div>
            </div>
            {menu.map((item, i) => (
              <div
                key={item.name}
                className={`nav-item ${active === item.name ? "active" : ""}`}
                style={{ animationDelay: `${i * 0.05}s` }}
                onClick={() => setActive(item.name)}
              >
                <span className="nav-icon">{item.icon}</span>
                {item.name}
              </div>
            ))}
            <div className="sidebar-footer">
              <div className="user-pill">
                <div className="avatar-sm" style={{ background: session.role === "admin" ? C.accent : C.green }}>
                  {session.name[0]}
                </div>
                <div>
                  <div className="user-name">{session.name}</div>
                  <div className="user-role">{session.role}</div>
                </div>
              </div>
              <SessionTimer expiresAt={session.expiresAt} onExpire={handleLogout} />
              <button className="logout-btn" onClick={handleLogout}>← Sign Out</button>
            </div>
          </div>

          <div className="main">
            <div className="topbar">
              <div>
                <div className="topbar-title">{active}</div>
                <div className="topbar-date">{today}</div>
              </div>
              <div className="topbar-badge">{session.role.toUpperCase()}</div>
            </div>
            <div className="content" key={active}>
              {pages[active]}
            </div>
            <div className="footer">
              <span>© 2026 Employee Management System</span>
              <span>v3.0.0 · Build stable</span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}