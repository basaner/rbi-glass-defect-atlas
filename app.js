(() => {
  // ==================== USAGE TELEMETRY (GOOGLE SHEETS) ====================
  const USAGE_LOG_URL = "https://script.google.com/macros/s/AKfycbxjXwV8E3Mce60FI1Uj9XJFyA7NvkJXESRDnVuZh03kgreVENnysqGgcRzcYtl6K805/exec";
  const USAGE_LOG_SECRET = "rbi_log_2026";
  const SESSION_ID = (() => {
    let sid = sessionStorage.getItem("rbi_atlas_sid");
    if (!sid) {
      sid = Math.random().toString(36).slice(2, 10) + Date.now().toString(36).slice(-4);
      sessionStorage.setItem("rbi_atlas_sid", sid);
    }
    return sid;
  })();

  function detectDeviceLabel() {
    const ua = navigator.userAgent || "";
    const os = /iPhone|iPad|iPod/i.test(ua)
      ? "iOS"
      : /Android/i.test(ua)
      ? "Android"
      : /Windows/i.test(ua)
      ? "Windows"
      : /Mac/i.test(ua)
      ? "macOS"
      : "Other";
    const form = /Mobi|Android|iPhone/i.test(ua)
      ? "Mobile"
      : /iPad|Tablet/i.test(ua)
      ? "Tablet"
      : "Desktop";
    return `${form} (${os})`;
  }

  function sendUsageLog(event, detail = "") {
    // 1. Forward custom event to Google Analytics 4 (GA4) if loaded
    if (typeof window.gtag === "function") {
      try {
        window.gtag("event", event, {
          event_category: "rbi_defect_atlas",
          event_label: String(detail || "").slice(0, 100),
        });
      } catch {}
    }

    // 2. Send detailed user log to Google Sheets Apps Script
    if (!USAGE_LOG_URL) return;
    try {
      const user = localStorage.getItem("rbi_mali_user_name_v1") || "ยังไม่ระบุชื่อ";
      const payload = JSON.stringify({
        secret: USAGE_LOG_SECRET,
        user,
        event,
        detail: String(detail || "").slice(0, 180),
        device: detectDeviceLabel(),
        sid: SESSION_ID,
      });
      fetch(USAGE_LOG_URL, {
        method: "POST",
        mode: "no-cors",
        headers: { "Content-Type": "text/plain;charset=utf-8" },
        body: payload,
        keepalive: true,
      }).catch(() => {});
    } catch {
      // Silent fail — never interrupt offline/shop-floor usage
    }
  }

  // ==================== AES-256-GCM DECRYPTION AUTH GATE ====================
  const KEY_STORAGE = "rbi_atlas_aes_key_v2";
  const FAIL_STORAGE = "rbi_atlas_fail_state_v1";
  const MAX_FAILS = 5;
  const LOCKOUT_MS = 30_000;

  function b64ToBytes(b64) {
    const bin = atob(b64);
    const arr = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) arr[i] = bin.charCodeAt(i);
    return arr;
  }

  function bytesToB64(bytes) {
    let bin = "";
    for (let i = 0; i < bytes.length; i++) bin += String.fromCharCode(bytes[i]);
    return btoa(bin);
  }

  async function deriveAesKey(passcode, saltBytes, iterations) {
    const baseKey = await crypto.subtle.importKey(
      "raw",
      new TextEncoder().encode(passcode),
      "PBKDF2",
      false,
      ["deriveKey"]
    );
    return crypto.subtle.deriveKey(
      { name: "PBKDF2", salt: saltBytes, iterations, hash: "SHA-256" },
      baseKey,
      { name: "AES-GCM", length: 256 },
      true,
      ["decrypt"]
    );
  }

  async function decryptWithKey(aesKey, bundle) {
    const iv = b64ToBytes(bundle.iv);
    const ct = b64ToBytes(bundle.ct);
    const plainBuf = await crypto.subtle.decrypt({ name: "AES-GCM", iv }, aesKey, ct);
    const jsonText = new TextDecoder().decode(plainBuf);
    return JSON.parse(jsonText);
  }

  async function tryAutoDecrypt(bundle) {
    const rawB64 = localStorage.getItem(KEY_STORAGE) || sessionStorage.getItem(KEY_STORAGE);
    if (!rawB64 || !window.crypto?.subtle) return null;
    try {
      const aesKey = await crypto.subtle.importKey(
        "raw",
        b64ToBytes(rawB64),
        { name: "AES-GCM" },
        false,
        ["decrypt"]
      );
      return await decryptWithKey(aesKey, bundle);
    } catch {
      localStorage.removeItem(KEY_STORAGE);
      sessionStorage.removeItem(KEY_STORAGE);
      return null;
    }
  }

  function lockApp() {
    localStorage.removeItem(KEY_STORAGE);
    sessionStorage.removeItem(KEY_STORAGE);
    location.reload();
  }

  let appBooted = false;
  function unlockAndBoot(DATA) {
    if (appBooted) return;
    appBooted = true;
    document.body.classList.remove("locked");
    const gate = document.getElementById("authGate");
    if (gate) gate.hidden = true;
    bootAtlasApp(DATA);
  }

  async function initSecureGate() {
    const bundle = window.RBI_DEFECT_ENCRYPTED;
    if (!bundle) {
      document.body.innerHTML = "<h2 style='padding:40px'>ไม่พบไฟล์ข้อมูลเข้ารหัส data/defects_data.enc.js ค่ะ</h2>";
      return;
    }

    // Apply saved theme immediately so login screen matches user preference
    const savedTheme = localStorage.getItem("rbi_defect_theme") || "light";
    document.documentElement.setAttribute("data-theme", savedTheme);

    const logoutBtn = document.getElementById("logoutBtn");
    if (logoutBtn) logoutBtn.addEventListener("click", lockApp);

    // Check Web Crypto availability (HTTPS or localhost)
    if (!window.crypto || !window.crypto.subtle) {
      const err = document.getElementById("authError");
      if (err) {
        err.textContent = "กรุณาเปิดผ่าน HTTPS (GitHub Pages) หรือ localhost เพื่อถอดรหัส AES-256-GCM ค่ะ";
        err.hidden = false;
      }
      return;
    }

    // Fast auto-unlock if this device already holds the derived session key
    const autoData = await tryAutoDecrypt(bundle);
    if (autoData) {
      unlockAndBoot(autoData);
      return;
    }

    const eye = document.getElementById("authEye");
    const inp = document.getElementById("authInput");
    const err = document.getElementById("authError");
    const card = document.getElementById("authCard");
    const submitBtn = document.querySelector(".auth-submit");
    setTimeout(() => inp && inp.focus(), 100);

    if (eye && inp) {
      eye.addEventListener("click", () => {
        const isPwd = inp.type === "password";
        inp.type = isPwd ? "text" : "password";
        eye.textContent = isPwd ? "🙈" : "👁️";
      });
    }

    function getFailState() {
      try {
        return JSON.parse(sessionStorage.getItem(FAIL_STORAGE) || '{"count":0,"until":0}');
      } catch {
        return { count: 0, until: 0 };
      }
    }

    function setFailState(st) {
      sessionStorage.setItem(FAIL_STORAGE, JSON.stringify(st));
    }

    let lockTimer = null;
    function updateLockoutUI() {
      const st = getFailState();
      const rem = st.until - Date.now();
      if (rem > 0) {
        const sec = Math.ceil(rem / 1000);
        if (submitBtn) submitBtn.disabled = true;
        if (err) {
          err.textContent = `ใส่รหัสผิดเกินกำหนด กรุณารอ ${sec} วินาทีค่ะ`;
          err.hidden = false;
        }
        clearTimeout(lockTimer);
        lockTimer = setTimeout(updateLockoutUI, 500);
        return true;
      }
      if (submitBtn) submitBtn.disabled = false;
      return false;
    }
    updateLockoutUI();

    const form = document.getElementById("authForm");
    if (form) {
      form.addEventListener("submit", async (e) => {
        e.preventDefault();
        if (updateLockoutUI()) return;

        const val = (inp.value || "").trim();
        if (!val) return;
        const origLabel = submitBtn.textContent;
        submitBtn.disabled = true;
        submitBtn.textContent = "กำลังถอดรหัสข้อมูล...";

        try {
          const aesKey = await deriveAesKey(val, b64ToBytes(bundle.salt), bundle.iterations);
          const data = await decryptWithKey(aesKey, bundle);
          err.hidden = true;
          sessionStorage.removeItem(FAIL_STORAGE);

          const rawBytes = new Uint8Array(await crypto.subtle.exportKey("raw", aesKey));
          const rawB64 = bytesToB64(rawBytes);
          const remember = document.getElementById("authRemember")?.checked;
          if (remember) localStorage.setItem(KEY_STORAGE, rawB64);
          else sessionStorage.setItem(KEY_STORAGE, rawB64);

          unlockAndBoot(data);
        } catch {
          const st = getFailState();
          st.count = (st.count || 0) + 1;
          if (st.count >= MAX_FAILS) {
            st.until = Date.now() + LOCKOUT_MS;
            st.count = 0;
          }
          setFailState(st);
          submitBtn.textContent = origLabel;
          if (!updateLockoutUI()) {
            submitBtn.disabled = false;
            err.textContent = `รหัสผ่านไม่ถูกต้อง กรุณาลองใหม่อีกครั้งค่ะ (${st.count}/${MAX_FAILS})`;
            err.hidden = false;
          }
          card.classList.remove("shake");
          void card.offsetWidth;
          card.classList.add("shake");
          inp.select();
        }
      });
    }
  }

  initSecureGate();

  function bootAtlasApp(DATA) {

  const SECTIONS = [
    { code: "E", th: "วิกฤต / ทั่วไป", en: "Critical / General" },
    { code: "F", th: "ปาก / คอขวด", en: "Finish / Neck" },
    { code: "G", th: "ไหล่ / ลำตัว / ตะเข็บ", en: "Body / Shoulder / Seam" },
    { code: "H", th: "ก้นขวด / แบ๊ฟเฟิล", en: "Bottom / Baffle" },
    { code: "J", th: "มิติ / รูปทรง", en: "Dimensional / Geometry" },
    { code: "K", th: "ความแข็งแรง / ปริมาตร", en: "Strength / Capacity" },
    { code: "P", th: "กระบวนการ / ฟีดเดอร์", en: "Process / Feeder" },
  ];

  const CHECK_CATS = [
    { key: "all", label: "ทั้งหมด", icon: "📋" },
    { key: "machine_setup", label: "การตั้งเครื่อง", icon: "⚙️" },
    { key: "equipment", label: "อุปกรณ์/แม่พิมพ์", icon: "🔧" },
    { key: "operational", label: "การเดินเครื่อง", icon: "🏭" },
    { key: "other", label: "น้ำแก้ว/อื่นๆ", icon: "🔥" },
  ];

  // State
  const state = {
    view: "catalog",
    search: "",
    section: null,
    quick: "all",
    sort: "ce",
    layout: "grid",
    lang: localStorage.getItem("rbi_defect_lang") || "both",
    theme: localStorage.getItem("rbi_defect_theme") || "light",
    favorites: new Set(JSON.parse(localStorage.getItem("rbi_defect_favs") || "[]")),
    checkedMap: JSON.parse(localStorage.getItem("rbi_defect_checks") || "{}"),
    activeDefectId: null,
    activeCheckCat: "all",
    codeSearch: "",
    codeSev: "all",
    filteredIds: [],
  };

  // Build quick lookup maps
  const defectById = new Map(DATA.defects.map((d) => [d.id, d]));
  const defectByCe = new Map(DATA.defects.map((d) => [d.ce_number, d]));
  const rbiCodeToDefectId = new Map();
  DATA.defects.forEach((d) => {
    d.aliases.forEach((a) => {
      if (a.rbi_code) rbiCodeToDefectId.set(String(a.rbi_code).trim(), d.id);
    });
  });

  // DOM helpers
  const $ = (sel) => document.querySelector(sel);
  const $$ = (sel) => Array.from(document.querySelectorAll(sel));

  function esc(str) {
    return String(str ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;");
  }

  function getSectionInfo(code) {
    return SECTIONS.find((s) => s.code === code) || { code, th: code, en: code };
  }

  // Apply theme & language
  function applyTheme() {
    document.documentElement.setAttribute("data-theme", state.theme);
    localStorage.setItem("rbi_defect_theme", state.theme);
  }

  function applyLang() {
    document.documentElement.setAttribute("data-lang", state.lang);
    localStorage.setItem("rbi_defect_lang", state.lang);
    $$(".lang-btn").forEach((b) => b.classList.toggle("active", b.dataset.lang === state.lang));
  }

  function saveFavorites() {
    localStorage.setItem("rbi_defect_favs", JSON.stringify(Array.from(state.favorites)));
    $("#navCountFav").textContent = state.favorites.size;
  }

  function saveChecks() {
    localStorage.setItem("rbi_defect_checks", JSON.stringify(state.checkedMap));
  }

  // Init stats & zone list
  function initMeta() {
    const m = DATA.meta;
    $("#navCountCatalog").textContent = m.total_defects;
    $("#navCountCases").textContent = m.total_cases;
    $("#navCountCodes").textContent = m.total_rbi_codes;
    $("#navCountFav").textContent = state.favorites.size;

    $("#statDefects").textContent = m.total_defects.toLocaleString();
    $("#statChecks").textContent = m.total_checks.toLocaleString();
    $("#statCodes").textContent = m.total_rbi_codes.toLocaleString();
    $("#statPhotos").textContent = m.total_images.toLocaleString();

    $("#cntAll").textContent = m.total_defects;
    $("#cntCases").textContent = DATA.defects.filter((d) => d.cases.length > 0).length;
    $("#cntHowto").textContent = DATA.defects.filter((d) => d.how_to_gf).length;
    $("#cntCrit").textContent = DATA.defects.filter((d) => d.section === "E").length;

    const countsBySec = {};
    DATA.defects.forEach((d) => {
      countsBySec[d.section] = (countsBySec[d.section] || 0) + 1;
    });

    $("#zoneList").innerHTML = SECTIONS.map((s) => `
      <button class="zone-btn" data-section="${s.code}">
        <span class="zone-btn-left">
          <span class="zone-code sec-${s.code}">${s.code}</span>
          <span class="zone-label">${esc(s.th)}</span>
        </span>
        <span class="zone-count">${countsBySec[s.code] || 0}</span>
      </button>
    `).join("");

    $$("#zoneList .zone-btn").forEach((btn) => {
      btn.addEventListener("click", () => toggleSection(btn.dataset.section));
    });

    $$(".bottle-zone").forEach((g) => {
      g.addEventListener("click", () => toggleSection(g.dataset.section));
      g.addEventListener("keydown", (e) => {
        if (e.key === "Enter" || e.key === " ") {
          e.preventDefault();
          toggleSection(g.dataset.section);
        }
      });
    });
  }

  function toggleSection(sec) {
    state.section = state.section === sec ? null : sec;
    if (state.section && state.quick === "critical") state.quick = "all";
    syncZoneUI();
    renderCatalog();
    if (state.section) {
      maliReactZone(state.section);
      sendUsageLog("filter_zone", `Zone ${state.section}`);
    } else maliSay(`แสดงครบทุกโซนแล้วค่ะ${maliCall()} อยากให้มะลิช่วยหาปัญหาไหนพิมพ์ค้นหาได้เลยนะคะ 🌸`);
  }

  function syncZoneUI() {
    $$("#zoneList .zone-btn").forEach((b) => b.classList.toggle("active", b.dataset.section === state.section));
    $$(".bottle-zone").forEach((g) => g.classList.toggle("active", g.dataset.section === state.section));
    $("#resetZoneBtn").hidden = !state.section;
  }

  // Filter & Sort Defects
  function getFilteredDefects() {
    const q = state.search.trim().toLowerCase();
    let list = DATA.defects.filter((d) => {
      if (state.section && d.section !== state.section) return false;
      if (state.quick === "cases" && d.cases.length === 0) return false;
      if (state.quick === "howto" && !d.how_to_gf) return false;
      if (state.quick === "critical" && d.section !== "E") return false;
      if (!q) return true;

      const ceStr = String(d.ce_number);
      if (ceStr === q.replace(/^#/, "")) return true;
      const hay = [
        d.name_th,
        d.name_en,
        d.def_th,
        d.def_en,
        d.zone,
        d.iqscan,
        ...d.aliases.map((a) => `${a.rbi_code} ${a.text}`),
        ...d.main_causes_th,
        ...d.main_causes_en,
      ]
        .join(" ")
        .toLowerCase();
      return hay.includes(q);
    });

    list.sort((a, b) => {
      if (state.sort === "ce") return a.ce_number - b.ce_number;
      if (state.sort === "cases") {
        const scoreA = (a.cases.length > 0 ? 2 : 0) + (a.how_to_gf ? 1 : 0);
        const scoreB = (b.cases.length > 0 ? 2 : 0) + (b.how_to_gf ? 1 : 0);
        return scoreB - scoreA || a.ce_number - b.ce_number;
      }
      if (state.sort === "checks") return b.checks.length - a.checks.length || a.ce_number - b.ce_number;
      if (state.sort === "name_th") return a.name_th.localeCompare(b.name_th, "th");
      if (state.sort === "name_en") return a.name_en.localeCompare(b.name_en, "en");
      return 0;
    });

    return list;
  }

  function renderDefectCard(d) {
    const isFav = state.favorites.has(d.id);
    const sec = getSectionInfo(d.section);
    const mediaHtml = d.image
      ? `<img src="${esc(d.image)}" alt="${esc(d.name_th)}" loading="lazy" />`
      : `<div class="card-placeholder"><span style="font-size:28px">🧪</span><span>CE #${d.ce_number} • ${esc(sec.en)}</span></div>`;

    return `
      <article class="defect-card" data-id="${d.id}">
        <div class="card-media">
          ${mediaHtml}
          <div class="card-badges-top">
            <div class="badge-group">
              <span class="ce-badge">#${String(d.ce_number).padStart(2, "0")}</span>
              <span class="sec-badge sec-${d.section}">${d.section}</span>
            </div>
            <button class="fav-star ${isFav ? "active" : ""}" data-fav="${d.id}" title="บันทึกรายการโปรด" aria-label="Favorite">
              ${isFav ? "★" : "☆"}
            </button>
          </div>
        </div>
        <div class="card-body">
          <h3 class="card-title-th lang-th-only">${esc(d.name_th)}</h3>
          <div class="card-title-en lang-en-only">${esc(d.name_en)}</div>
          <p class="card-def lang-th-only">${esc(d.def_th || d.def_en)}</p>
          <p class="card-def card-def-en-only lang-en-only">${esc(d.def_en)}</p>
          <div class="card-footer">
            <div class="meta-tags">
              <span class="tag tag-mono">✓ ${d.checks.length} จุดตรวจ</span>
              ${d.cases.length > 0 ? `<span class="tag tag-gold">★ เคส RBI (${d.cases.length})</span>` : ""}
              ${d.how_to_gf ? `<span class="tag tag-blue">📘 How-to-GF</span>` : ""}
            </div>
          </div>
        </div>
      </article>
    `;
  }

  function bindCardEvents(container) {
    container.querySelectorAll(".defect-card").forEach((card) => {
      card.addEventListener("click", (e) => {
        const favBtn = e.target.closest("[data-fav]");
        if (favBtn) {
          e.stopPropagation();
          const id = Number(favBtn.dataset.fav);
          toggleFavorite(id);
          return;
        }
        openDetailModal(Number(card.dataset.id));
      });
    });
  }

  function renderCatalog() {
    const list = getFilteredDefects();
    state.filteredIds = list.map((d) => d.id);
    const grid = $("#defectGrid");
    grid.classList.toggle("list-layout", state.layout === "list");

    $("#resultsCount").textContent = `แสดง ${list.length} จาก ${DATA.defects.length} ปัญหา`;
    const pill = $("#activeFilterPill");
    if (state.section) {
      const s = getSectionInfo(state.section);
      pill.textContent = `โซน ${s.code}: ${s.th}`;
      pill.hidden = false;
    } else {
      pill.hidden = true;
    }

    if (list.length === 0) {
      grid.innerHTML = "";
      $("#emptyState").hidden = false;
      return;
    }

    $("#emptyState").hidden = true;
    grid.innerHTML = list.map(renderDefectCard).join("");
    bindCardEvents(grid);
  }

  function renderFavorites() {
    const list = DATA.defects.filter((d) => state.favorites.has(d.id));
    const grid = $("#favGrid");
    if (list.length === 0) {
      grid.innerHTML = "";
      $("#favEmpty").hidden = false;
      return;
    }
    $("#favEmpty").hidden = true;
    grid.innerHTML = list.map(renderDefectCard).join("");
    bindCardEvents(grid);
  }

  function toggleFavorite(id) {
    if (state.favorites.has(id)) state.favorites.delete(id);
    else state.favorites.add(id);
    saveFavorites();
    renderCatalog();
    if (state.view === "favorites") renderFavorites();
    if (state.activeDefectId === id) updateModalFavButton(id);
  }

  // ==================== CASES VIEW ====================
  function renderCasesView() {
    $("#casesGrid").innerHTML = DATA.cases
      .map(
        (c) => `
      <article class="case-card">
        <div class="case-meta">
          <span class="tag tag-gold tag-mono">${esc(c.line)}</span>
          <span class="tag tag-blue tag-mono">${esc(c.product_code)}</span>
          ${c.ce_number ? `<span class="tag tag-mono">CE #${c.ce_number}</span>` : ""}
          ${c.date_recorded ? `<span class="tag">${esc(c.date_recorded)}</span>` : ""}
        </div>
        <h3 class="case-title">${esc(c.title_th)}</h3>
        ${c.iqscan_signal ? `<div class="case-row"><strong>📡 สัญญาณ IQ Scan:</strong> ${esc(c.iqscan_signal)}</div>` : ""}
        <div class="case-row"><strong>🔎 อาการหน้างาน:</strong> ${esc(c.symptom_th)}</div>
        <div class="case-row"><strong>🎯 สาเหตุรากเหง้า:</strong> ${esc(c.root_cause_th)}</div>
        <div class="case-row"><strong>✅ การแก้ไขที่ยืนยันผล:</strong> ${esc(c.action_taken_th)}</div>
        <div style="margin-top:auto;padding-top:8px">
          <button class="link-btn" data-open-defect="${c.defect_id}">เปิดคู่มือแก้ไข: ${esc(c.defect_name_th || c.defect_name_en)} →</button>
        </div>
      </article>
    `
      )
      .join("");

    $$("#casesGrid [data-open-defect]").forEach((btn) => {
      btn.addEventListener("click", () => openDetailModal(Number(btn.dataset.openDefect)));
    });
  }

  // ==================== RBI CODES TABLE ====================
  function renderCodesTable() {
    const q = state.codeSearch.trim().toLowerCase();
    const sev = state.codeSev;
    const rows = DATA.rbi_codes.filter((r) => {
      if (sev !== "all" && String(r.severity_class) !== sev) return false;
      if (!q) return true;
      return `${r.code} ${r.name_th} ${r.name_en} ${r.zone}`.toLowerCase().includes(q);
    });

    const sevLabel = { 1: "Class 1 • Critical", 2: "Class 2 • Major", 3: "Class 3 • Minor+", 4: "Class 4 • Minor" };
    $("#codesTableBody").innerHTML = rows
      .map((r) => {
        const mappedId = rbiCodeToDefectId.get(String(r.code).trim());
        const mappedDefect = mappedId ? defectById.get(mappedId) : null;
        return `
        <tr>
          <td><strong style="font-family:var(--font-mono)">${esc(r.code)}</strong></td>
          <td><span class="sev-pill sev-pill-${r.severity_class || 4}">${sevLabel[r.severity_class] || "—"}</span></td>
          <td><strong>${esc(r.name_th)}</strong></td>
          <td style="color:var(--text-secondary)">${esc(r.name_en)}</td>
          <td><span class="tag">${esc(r.zone || "—")}</span></td>
          <td>
            ${
              mappedDefect
                ? `<button class="link-btn" data-open-defect="${mappedDefect.id}">CE #${mappedDefect.ce_number} →</button>`
                : `<span style="color:var(--text-muted);font-size:12px">—</span>`
            }
          </td>
        </tr>`;
      })
      .join("");

    $$("#codesTableBody [data-open-defect]").forEach((btn) => {
      btn.addEventListener("click", () => openDetailModal(Number(btn.dataset.openDefect)));
    });
  }

  // ==================== DETAIL MODAL ====================
  function updateModalFavButton(id) {
    const btn = $("#modalFavBtn");
    const isFav = state.favorites.has(id);
    btn.classList.toggle("active-fav", isFav);
    btn.textContent = isFav ? "★ บันทึกโปรดแล้ว" : "☆ บันทึกโปรด";
  }

  function openDetailModal(id) {
    const d = defectById.get(id);
    if (!d) return;
    state.activeDefectId = id;
    state.activeCheckCat = "all";

    const sec = getSectionInfo(d.section);
    $("#modalCePill").textContent = `CE #${String(d.ce_number).padStart(2, "0")}`;
    const secPill = $("#modalSecPill");
    secPill.className = `modal-sec-pill sec-${d.section}`;
    secPill.textContent = `${d.section} • ${sec.th}`;
    updateModalFavButton(id);

    const photoHtml = d.image
      ? `<div class="detail-photo-wrap" id="detailPhotoWrap">
           <img src="${esc(d.image)}" alt="${esc(d.name_th)}" />
           <span class="zoom-hint">🔍 คลิกเพื่อขยายภาพ</span>
         </div>`
      : `<div class="detail-photo-wrap" style="cursor:default">
           <div class="card-placeholder"><span style="font-size:42px">🧪</span><span>RBI Process / Standard Defect</span></div>
         </div>`;

    const maxCauses = Math.max(d.main_causes_th.length, d.main_causes_en.length);
    let causesHtml = "";
    if (maxCauses > 0) {
      const items = [];
      for (let i = 0; i < maxCauses; i++) {
        items.push(`
          <div class="cause-card">
            <span class="cause-num">${String(i + 1).padStart(2, "0")}</span>
            <div>
              <div class="cause-text lang-th-only">${esc(d.main_causes_th[i] || d.main_causes_en[i])}</div>
              <div class="cause-sub lang-en-only">${esc(d.main_causes_en[i] || "")}</div>
            </div>
          </div>
        `);
      }
      causesHtml = `
        <div class="detail-section">
          <h3 class="detail-section-title">🎯 สาเหตุสำคัญ (Main Causes)</h3>
          <div class="causes-grid">${items.join("")}</div>
        </div>
      `;
    }

    const howToHtml = d.how_to_gf
      ? `<div class="detail-section">
           <h3 class="detail-section-title">📘 แนวทางมาตรฐานโรงงาน RBI (How-to-GF)</h3>
           <div class="howto-card">${esc(d.how_to_gf)}</div>
         </div>`
      : "";

    const casesHtml =
      d.cases.length > 0
        ? `<div class="detail-section">
             <h3 class="detail-section-title">★ เคสจริงหน้างาน RBI (${d.cases.length} เคส)</h3>
             <div class="cases-grid" style="grid-template-columns:1fr">
               ${d.cases
                 .map(
                   (c) => `
                 <div class="case-card">
                   <div class="case-meta">
                     <span class="tag tag-gold tag-mono">${esc(c.line)}</span>
                     <span class="tag tag-blue tag-mono">${esc(c.product_code)}</span>
                     ${c.iqscan_signal ? `<span class="tag">📡 ${esc(c.iqscan_signal)}</span>` : ""}
                   </div>
                   <h4 class="case-title">${esc(c.title_th)}</h4>
                   <div class="case-row"><strong>อาการ:</strong> ${esc(c.symptom_th)}</div>
                   <div class="case-row"><strong>สาเหตุ:</strong> ${esc(c.root_cause_th)}</div>
                   <div class="case-row"><strong>การแก้ไข:</strong> ${esc(c.action_taken_th)}</div>
                 </div>
               `
                 )
                 .join("")}
             </div>
           </div>`
        : "";

    const aliasesHtml =
      d.aliases.length > 0
        ? `<div class="detail-section">
             <h3 class="detail-section-title">🏷️ รหัสปัญหา RBI และชื่อเรียกที่เกี่ยวข้อง (${d.aliases.length})</h3>
             <div class="alias-wrap">
               ${d.aliases
                 .map(
                   (a) => `
                 <span class="alias-chip">
                   ${a.severity ? `<span class="sev-dot sev-${a.severity}" title="Class ${a.severity}"></span>` : ""}
                   ${a.rbi_code ? `<strong style="font-family:var(--font-mono)">${esc(a.rbi_code)}</strong>` : ""}
                   <span>${esc(a.text)}</span>
                 </span>
               `
                 )
                 .join("")}
             </div>
           </div>`
        : "";

    $("#modalBody").innerHTML = `
      <div class="detail-hero">
        ${photoHtml}
        <div>
          <h2 id="modalTitle" class="detail-title-th lang-th-only">${esc(d.name_th)}</h2>
          <div class="detail-title-en lang-en-only">${esc(d.name_en)}</div>
          <div class="detail-meta-bar">
            <span class="tag">📍 โซน: ${esc(d.zone)}</span>
            ${d.iqscan ? `<span class="tag tag-blue">📡 IQ Scan: ${esc(d.iqscan)}</span>` : ""}
            <span class="tag tag-mono">✓ ${d.checks.length} จุดตรวจสอบ</span>
          </div>

          <div class="info-box">
            <div class="info-box-label">คำนิยาม (Definition)</div>
            <p class="lang-th-only">${esc(d.def_th || d.def_en)}</p>
            <p class="sub-en lang-en-only">${esc(d.def_en)}</p>
          </div>

          ${
            d.caused_th || d.caused_en
              ? `<div class="info-box">
                   <div class="info-box-label">กลไกการเกิดปัญหา (Caused By)</div>
                   <p class="lang-th-only">${esc(d.caused_th || d.caused_en)}</p>
                   <p class="sub-en lang-en-only">${esc(d.caused_en)}</p>
                 </div>`
              : ""
          }
        </div>
      </div>

      ${causesHtml}

      <div class="detail-section">
        <div class="checklist-header">
          <h3 class="detail-section-title" style="margin:0">🛠️ รายการตรวจสอบและแก้ไข (Interactive Checklist)</h3>
          <div class="progress-wrap">
            <span id="checkProgressText">ตรวจแล้ว 0 / ${d.checks.length}</span>
            <div class="progress-bar"><div class="progress-fill" id="checkProgressFill" style="width:0%"></div></div>
            <button class="btn-ghost-sm" id="resetChecksBtn" style="padding:3px 9px;font-size:11.5px">รีเซ็ต</button>
          </div>
        </div>
        <div class="check-tabs" id="checkTabs"></div>
        <div class="checklist-items" id="checklistItems"></div>
      </div>

      ${howToHtml}
      ${casesHtml}
      ${aliasesHtml}
    `;

    // Bind photo lightbox
    const photoWrap = $("#detailPhotoWrap");
    if (photoWrap && d.image) {
      photoWrap.addEventListener("click", () => openLightbox(d.image, `CE #${d.ce_number} — ${d.name_th} (${d.name_en})`));
    }

    $("#resetChecksBtn").addEventListener("click", () => {
      delete state.checkedMap[d.id];
      saveChecks();
      renderChecklist(d);
    });

    renderChecklist(d);
    $("#detailModal").hidden = false;
    document.body.style.overflow = "hidden";
    history.replaceState(null, "", `#defect-${d.ce_number}`);
    maliReactDefect(d);
    sendUsageLog("view_defect", `CE #${d.ce_number} ${d.name_th}`);
  }

  function renderChecklist(d) {
    const doneSet = new Set(state.checkedMap[d.id] || []);
    const counts = { all: d.checks.length };
    d.checks.forEach((c) => {
      counts[c.category] = (counts[c.category] || 0) + 1;
    });

    $("#checkTabs").innerHTML = CHECK_CATS.filter((c) => c.key === "all" || (counts[c.key] || 0) > 0)
      .map(
        (c) => `
      <button class="check-tab ${state.activeCheckCat === c.key ? "active" : ""}" data-cat="${c.key}">
        ${c.icon} ${c.label} (${counts[c.key] || 0})
      </button>
    `
      )
      .join("");

    $$("#checkTabs .check-tab").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.activeCheckCat = btn.dataset.cat;
        renderChecklist(d);
      });
    });

    const filtered = state.activeCheckCat === "all" ? d.checks : d.checks.filter((c) => c.category === state.activeCheckCat);

    $("#checklistItems").innerHTML = filtered
      .map((c) => {
        const checked = doneSet.has(c.id);
        return `
        <label class="check-item ${checked ? "checked" : ""}">
          <input type="checkbox" data-cid="${c.id}" ${checked ? "checked" : ""} />
          <div>
            <span class="check-cat-tag">${esc(c.category_th || c.category)}</span>
            <div class="check-th lang-th-only">${esc(c.th || c.en)}</div>
            <div class="check-en lang-en-only">${esc(c.en)}</div>
          </div>
        </label>
      `;
      })
      .join("");

    $$("#checklistItems input[type=checkbox]").forEach((cb) => {
      cb.addEventListener("change", () => {
        const cid = Number(cb.dataset.cid);
        const set = new Set(state.checkedMap[d.id] || []);
        if (cb.checked) set.add(cid);
        else set.delete(cid);
        state.checkedMap[d.id] = Array.from(set);
        saveChecks();
        cb.closest(".check-item").classList.toggle("checked", cb.checked);
        const prog = updateCheckProgress(d);
        if (cb.checked) maliReactChecklist(prog.done, prog.total);
      });
    });

    updateCheckProgress(d);
  }

  function updateCheckProgress(d) {
    const done = (state.checkedMap[d.id] || []).length;
    const total = d.checks.length || 1;
    const pct = Math.round((done / total) * 100);
    $("#checkProgressText").textContent = `ตรวจแล้ว ${done} / ${d.checks.length}`;
    $("#checkProgressFill").style.width = `${pct}%`;
    return { done, total: d.checks.length, pct };
  }

  function closeDetailModal() {
    $("#detailModal").hidden = true;
    document.body.style.overflow = "";
    state.activeDefectId = null;
    if (location.hash.startsWith("#defect-")) {
      history.replaceState(null, "", "#catalog");
    }
  }

  function navigateModal(dir) {
    if (!state.activeDefectId) return;
    const pool = state.filteredIds.length > 0 ? state.filteredIds : DATA.defects.map((d) => d.id);
    const idx = pool.indexOf(state.activeDefectId);
    if (idx === -1) return;
    const nextIdx = (idx + dir + pool.length) % pool.length;
    openDetailModal(pool[nextIdx]);
  }

  // Lightbox
  function openLightbox(src, caption) {
    $("#lightboxImg").src = src;
    $("#lightboxCaption").textContent = caption;
    $("#lightbox").hidden = false;
  }

  function closeLightbox() {
    $("#lightbox").hidden = true;
  }

  // View Switching
  function switchView(view) {
    state.view = view;
    $$(".nav-btn").forEach((b) => b.classList.toggle("active", b.dataset.view === view));
    $$(".view-section").forEach((s) => s.classList.toggle("active", s.id === `view-${view}`));
    if (view === "favorites") renderFavorites();
    if (view === "codes") renderCodesTable();
    window.scrollTo({ top: 0, behavior: "instant" });
    maliReactView(view);
    sendUsageLog("view_tab", view);
  }

  // Bind Global Events
  function bindEvents() {
    $$(".nav-btn").forEach((btn) => btn.addEventListener("click", () => switchView(btn.dataset.view)));
    $("#brandHome").addEventListener("click", (e) => {
      e.preventDefault();
      switchView("catalog");
    });
    $("#goCatalogBtn").addEventListener("click", () => switchView("catalog"));

    $$(".lang-btn").forEach((btn) =>
      btn.addEventListener("click", () => {
        state.lang = btn.dataset.lang;
        applyLang();
      })
    );

    $("#themeToggle").addEventListener("click", () => {
      state.theme = state.theme === "light" ? "dark" : "light";
      applyTheme();
      if (state.theme === "dark") {
        maliSay(`เปลี่ยนเป็นโหมดมืด (Night Shift) ให้แล้วค่ะ${maliCall()} 🌙 สบายตาขึ้นเยอะเลยใช่ไหมคะ`);
      } else {
        maliSay(`กลับมาโหมดสว่างสดใสแล้วค่ะ${maliCall()} ☀️ อ่านง่ายชัดเจนเลยนะคะ`);
      }
    });

    const searchInput = $("#searchInput");
    let searchTimer = null;
    searchInput.addEventListener("input", () => {
      state.search = searchInput.value;
      $("#searchClear").hidden = !state.search;
      renderCatalog();
      clearTimeout(searchTimer);
      if (state.search.trim().length >= 2) {
        searchTimer = setTimeout(() => {
          const n = state.filteredIds.length;
          if (n > 0) maliSay(`มะลิค้นเจอ "${state.search.trim()}" ทั้งหมด ${n} รายการค่ะ${maliCall()} แตะดูรายละเอียดได้เลยนะคะ ✨`);
          else maliSay(`เอ๊ะ ยังไม่เจอคำว่า "${state.search.trim()}" ค่ะ${maliCall()} ลองพิมพ์คำสั้นลง เช่น ร้าว, ปาก, ก้น หรือตะเข็บดูนะคะ`);
          sendUsageLog("search", `${state.search.trim()} (${n} results)`);
        }, 650);
      }
    });
    $("#searchClear").addEventListener("click", () => {
      searchInput.value = "";
      state.search = "";
      $("#searchClear").hidden = true;
      renderCatalog();
      searchInput.focus();
    });

    $$("#quickChips .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.quick = chip.dataset.quick;
        if (state.quick === "critical") state.section = null;
        $$("#quickChips .chip").forEach((c) => c.classList.toggle("active", c === chip));
        syncZoneUI();
        renderCatalog();
      });
    });

    $("#resetZoneBtn").addEventListener("click", () => {
      state.section = null;
      syncZoneUI();
      renderCatalog();
    });

    $("#clearAllFiltersBtn").addEventListener("click", () => {
      state.search = "";
      state.section = null;
      state.quick = "all";
      searchInput.value = "";
      $("#searchClear").hidden = true;
      $$("#quickChips .chip").forEach((c) => c.classList.toggle("active", c.dataset.quick === "all"));
      syncZoneUI();
      renderCatalog();
    });

    $("#sortSelect").addEventListener("change", (e) => {
      state.sort = e.target.value;
      renderCatalog();
    });

    $$(".view-btn").forEach((btn) => {
      btn.addEventListener("click", () => {
        state.layout = btn.dataset.layout;
        $$(".view-btn").forEach((b) => b.classList.toggle("active", b === btn));
        renderCatalog();
      });
    });

    // Codes view filters
    $("#codeSearchInput").addEventListener("input", (e) => {
      state.codeSearch = e.target.value;
      renderCodesTable();
    });
    $$("#severityFilters .chip").forEach((chip) => {
      chip.addEventListener("click", () => {
        state.codeSev = chip.dataset.sev;
        $$("#severityFilters .chip").forEach((c) => c.classList.toggle("active", c === chip));
        renderCodesTable();
      });
    });

    // Modal controls
    $("#modalClose").addEventListener("click", closeDetailModal);
    $("#detailModal").addEventListener("click", (e) => {
      if (e.target.id === "detailModal") closeDetailModal();
    });
    $("#modalPrev").addEventListener("click", () => navigateModal(-1));
    $("#modalNext").addEventListener("click", () => navigateModal(1));
    $("#modalFavBtn").addEventListener("click", () => {
      if (state.activeDefectId) toggleFavorite(state.activeDefectId);
    });
    $("#modalPrintBtn").addEventListener("click", () => window.print());

    // Lightbox
    $("#lightboxClose").addEventListener("click", closeLightbox);
    $("#lightbox").addEventListener("click", (e) => {
      if (e.target.id === "lightbox") closeLightbox();
    });

    // Keyboard shortcuts
    document.addEventListener("keydown", (e) => {
      if (!$("#lightbox").hidden && e.key === "Escape") {
        closeLightbox();
        return;
      }
      if (!$("#detailModal").hidden) {
        if (e.key === "Escape") closeDetailModal();
        else if (e.key === "ArrowLeft") navigateModal(-1);
        else if (e.key === "ArrowRight") navigateModal(1);
      }
    });
  }

  // ==================== MALI CONTEXTUAL COMPANION ====================
  const MALI_NAME_KEY = "rbi_mali_user_name_v1";
  let maliUserName = localStorage.getItem(MALI_NAME_KEY) || "";
  let maliTipIdx = 0;
  let maliSmileTimer = null;

  function formatCallName(raw) {
    const t = (raw || "").trim();
    if (!t) return "พี่";
    if (/^(พี่|คุณ|น้อง|ช่าง|หัวหน้า)/.test(t)) return t;
    return `พี่${t}`;
  }

  function maliCall() {
    return formatCallName(maliUserName);
  }

  function maliSay(text, openBubble = true) {
    const speech = $("#maliSpeechText");
    const bubble = $("#maliBubble");
    const btn = $("#maliAvatarBtn");
    const img = $("#maliAvatarImg");
    if (!speech || !bubble) return;
    speech.textContent = text;
    if (openBubble) bubble.classList.remove("hidden");
    if (img) img.src = "images/mali_happy.png";
    if (btn) {
      btn.classList.remove("talking");
      void btn.offsetWidth;
      btn.classList.add("talking");
    }
    clearTimeout(maliSmileTimer);
    maliSmileTimer = setTimeout(() => {
      if (img) img.src = "images/mali_smile.png";
    }, 3200);
  }

  function maliShiftGreeting() {
    const h = new Date().getHours();
    const who = maliCall();
    if (h >= 6 && h < 14) {
      return `สวัสดีตอนเช้าค่ะ${who} ☀️ วันนี้ขอให้ไลน์เดินนิ่งๆ ไร้ขวดเสียนะคะ ถ้าเจอปัญหาจุดไหนจิ้มบนรูปขวดให้มะลิช่วยหาได้เลยค่ะ`;
    }
    if (h >= 14 && h < 22) {
      return `สวัสดีรอบบ่ายค่ะ${who} 🌤️ มีปัญหาขวดจุดไหนให้มะลิช่วยเช็กไหมคะ พิมพ์ค้นหาหรือแตะโซนบนรูปขวดได้เลยค่ะ`;
    }
    return `สู้ๆ นะคะ${who} กะดึกแล้ว 🌙 กดปุ่มพระจันทร์ด้านบนเป็นโหมดมืดได้นะคะ จะได้ไม่แสบตาค่ะ`;
  }

  function maliReactZone(sec) {
    const who = maliCall();
    const map = {
      E: `หมวด Critical (E) เลยนะคะ${who}! 🚨 กลุ่มนี้เสี่ยง Hold สูง รีบไล่เช็กตามจุดสำคัญด้านในเลยค่ะ`,
      F: `โซนปากและคอขวด (F) ค่ะ${who} อย่าลืมเช็กเน็กริง, ระยะ Plunger และลม Counterblow นะคะ`,
      G: `โซนไหล่ ลำตัว และตะเข็บ (G) ค่ะ${who} ลองดูการสวอป อุณหภูมิแม่พิมพ์ และแนวประกบพิมพ์นะคะ`,
      H: `โซนก้นขวดและแบ๊ฟเฟิล (H) ค่ะ${who} เช็กแนวแบ๊ฟเฟิล ลมคูลลิ่งก้น และรอยลงก้อนแก้วด้วยนะคะ`,
      J: `หมวดมิติและรูปทรง (J) ค่ะ${who} ลองดูค่า T/E/B/H และความนิ่งของลม Final Blow นะคะ`,
      K: `หมวดความแข็งแรงและปริมาตร (K) ค่ะ${who} อย่าลืมเช็กน้ำหนักก้อนแก้วและการกระจายเนื้อแก้วนะคะ`,
      P: `หมวดกระบวนการและฟีดเดอร์ (P) ค่ะ${who} ลองดูแนวโน้มอุณหภูมิ Forehearth Z3/Z2/Z1 ประกอบด้วยนะคะ`,
    };
    maliSay(map[sec] || `กำลังดูโซน ${sec} อยู่นะคะ${who} 🌸`);
  }

  function maliReactDefect(d) {
    const who = maliCall();
    if (d.cases && d.cases.length > 0) {
      maliSay(`ข้อนี้มีเคสแก้ปัญหาจริงจากไลน์ RBI ด้วยนะคะ${who}! ⭐ เลื่อนลงไปดูวิธีแก้ที่หน้างานเคยใช้ได้ผลได้เลยค่ะ`);
    } else if (d.how_to_gf) {
      maliSay(`ข้อนี้มีแนวทาง How-to-GF ของโรงงานเราด้วยนะคะ${who} 📘 ลองดูควบคู่กับ Checklist ได้เลยค่ะ`);
    } else {
      maliSay(`กำลังดูเรื่อง "${d.name_th}" นะคะ${who} ลองติ๊ก Checklist ทีละข้อได้เลย มะลิช่วยนับให้ค่ะ 💪`);
    }
  }

  function maliReactChecklist(done, total) {
    const who = maliCall();
    if (total > 0 && done >= total) {
      maliSay(`เก่งมากค่ะ${who}! 🎉 ตรวจครบทั้ง ${total} ข้อแล้ว ขอให้ไลน์กลับมาเดินนิ่งสวยๆ นะคะ`);
    } else if (done === 1 || done % 3 === 0) {
      maliSay(`เยี่ยมเลยค่ะ${who} ตรวจไปแล้ว ${done}/${total} ข้อ ค่อยๆ ไล่เช็กทีละจุดนะคะ มะลิเป็นกำลังใจให้ค่ะ 🌼`);
    }
  }

  function maliReactView(view) {
    const who = maliCall();
    if (view === "cases") {
      maliSay(`รวมเคสแก้ปัญหาจริงจากพี่ๆ ไลน์ L11–L15 เลยค่ะ${who} อ่านไว้เป็นแนวทางช่วยปิดงานไวขึ้นเยอะเลย ⭐`);
    } else if (view === "codes") {
      maliSay(`ตารางรหัสปัญหา RBI ครบทั้ง 343 รหัสค่ะ${who} พิมพ์เลขรหัส 3 หลักค้นหาได้เลยนะคะ 🔎`);
    } else if (view === "favorites") {
      maliSay(`รายการที่${who} ติดดาวไว้ค่ะ เปิดดูด่วนเวลาหน้างานเร่งๆ สะดวกมากเลย ★`);
    }
  }

  function maliNextTip() {
    const who = maliCall();
    const tips = [
      `ทิปส์จากมะลิค่ะ${who} 💡 เวลาขวดร้าว (Check) ลองดูว่าเป็นร้าวร้อนหรือร้าวเย็นก่อน จะไล่หาจุดแก้ได้ไวขึ้นครึ่งหนึ่งเลยค่ะ`,
      `ถ้าเจอปัญหาบ่อยในไลน์${who} กดปุ่มดาว ★ เก็บไว้ใน "รายการโปรด" ได้นะคะ รอบหน้าเปิดปุ๊บเจอปั๊บเลย`,
      `${who} แตะที่รูปขวดในหัวข้อปัญหาเพื่อขยายดูภาพชัดๆ ได้ด้วยนะคะ 🔍`,
      `เหนื่อยไหมคะ${who} อย่าลืมดื่มน้ำพักสายตาบ้างนะคะ มะลิอยู่เป็นเพื่อนหน้าไลน์ตลอดเลยค่ะ 🌸`,
      `ถ้าใช้บนมือถือ กด "Add to Home Screen" ไว้หน้าจอได้เลยนะคะ${who} เปิดใช้งานง่ายเหมือนแอปเลย 📱`,
      `ต้องการใบตรวจสอบไปส่งต่อกะถัดไป กดปุ่ม "🖨️ พิมพ์" ในหน้าปัญหาได้เลยค่ะ${who}`,
    ];
    maliSay(tips[maliTipIdx % tips.length]);
    maliTipIdx += 1;
  }

  function openMaliNameModal() {
    const modal = $("#maliNameModal");
    const inp = $("#maliNameInput");
    if (!modal) return;
    if (inp) inp.value = maliUserName;
    modal.hidden = false;
    setTimeout(() => inp && inp.focus(), 100);
  }

  function closeMaliNameModal(nameVal) {
    const modal = $("#maliNameModal");
    if (modal) modal.hidden = true;
    const cleaned = (nameVal || "").trim();
    maliUserName = cleaned || "พี่";
    localStorage.setItem(MALI_NAME_KEY, maliUserName);
    maliSay(maliShiftGreeting(), true);
    sendUsageLog("set_name", maliCall());
  }

  function initMaliCompanion() {
    const form = $("#maliNameForm");
    if (form) {
      form.addEventListener("submit", (e) => {
        e.preventDefault();
        closeMaliNameModal($("#maliNameInput")?.value || "");
      });
    }
    $("#maliSkipBtn")?.addEventListener("click", () => closeMaliNameModal("พี่"));
    $("#maliRenameBtn")?.addEventListener("click", openMaliNameModal);
    $("#maliHideBubbleBtn")?.addEventListener("click", () => $("#maliBubble")?.classList.add("hidden"));
    $("#maliNextTipBtn")?.addEventListener("click", maliNextTip);
    $("#maliAvatarBtn")?.addEventListener("click", () => {
      const bubble = $("#maliBubble");
      if (bubble.classList.contains("hidden")) {
        bubble.classList.remove("hidden");
        maliNextTip();
      } else {
        maliNextTip();
      }
    });

    window._maliOnUnlocked = () => {
      if (!localStorage.getItem(MALI_NAME_KEY)) {
        openMaliNameModal();
      } else {
        maliUserName = localStorage.getItem(MALI_NAME_KEY) || "พี่";
        maliSay(maliShiftGreeting(), true);
        sendUsageLog("login", `returning (${maliCall()})`);
      }
    };

    // If already unlocked on page load
    if (!document.body.classList.contains("locked")) {
      window._maliOnUnlocked();
    }
  }

  // Boot
  applyTheme();
  applyLang();
  initMeta();
  bindEvents();
  renderCatalog();
  renderCasesView();
  initMaliCompanion();

  // Deep link support (#defect-33)
  if (location.hash.startsWith("#defect-")) {
    const ceNum = Number(location.hash.replace("#defect-", ""));
    const target = defectByCe.get(ceNum);
    if (target) openDetailModal(target.id);
  }
  } // end bootAtlasApp
})();
