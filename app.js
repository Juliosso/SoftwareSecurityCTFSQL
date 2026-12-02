(function () {
    'use strict';

    // Verwijder het <script>-element direct na laden uit de DOM
    if (document.currentScript && document.currentScript.parentNode) {
        document.currentScript.parentNode.removeChild(document.currentScript);
    }

    /* ---------------------------------------------------------------
     * 1. CRYPTO-HULPFUNCTIES (DYNAMISCHE FLAGS, WACHTWOORDEN & SHA-256)
     * --------------------------------------------------------------- */
    function randomHex(byteCount) {
        const bytes = new Uint8Array(byteCount);
        if (window.crypto && typeof window.crypto.getRandomValues === 'function') {
            window.crypto.getRandomValues(bytes);
        } else {
            for (let i = 0; i < bytes.length; i++) {
                bytes[i] = Math.floor(Math.random() * 256);
            }
        }
        return Array.from(bytes, function (b) {
            return b.toString(16).padStart(2, '0');
        }).join('');
    }

    // Pure-JS SHA-256 fallback voor lokale file://-tests waar crypto.subtle ontbreekt
    function sha256Fallback(ascii) {
        function rightRotate(value, amount) {
            return (value >>> amount) | (value << (32 - amount));
        }
        const utf8 = unescape(encodeURIComponent(ascii));
        const words = [];
        const bitLength = utf8.length * 8;

        const hash = [
            0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
            0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
        ];
        const k = [
            0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
            0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
            0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
            0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
            0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
            0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
            0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
            0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2
        ];

        const padded = utf8 + '\x80';
        const totalLen = padded.length;
        for (let i = 0; i < totalLen; i++) {
            words[i >> 2] = (words[i >> 2] || 0) | (padded.charCodeAt(i) << ((3 - (i % 4)) * 8));
        }
        let wordLen = Math.ceil(totalLen / 4);
        while ((wordLen % 16) !== 14) {
            words[wordLen++] = 0;
        }
        words[wordLen++] = Math.floor(bitLength / 0x100000000);
        words[wordLen++] = bitLength >>> 0;

        const w = new Array(64);
        for (let j = 0; j < words.length; j += 16) {
            for (let i = 0; i < 16; i++) w[i] = words[j + i] | 0;
            for (let i = 16; i < 64; i++) {
                const s0 = rightRotate(w[i - 15], 7) ^ rightRotate(w[i - 15], 18) ^ (w[i - 15] >>> 3);
                const s1 = rightRotate(w[i - 2], 17) ^ rightRotate(w[i - 2], 19) ^ (w[i - 2] >>> 10);
                w[i] = (w[i - 16] + s0 + w[i - 7] + s1) | 0;
            }

            let a = hash[0], b = hash[1], c = hash[2], d = hash[3];
            let e = hash[4], f = hash[5], g = hash[6], h = hash[7];

            for (let i = 0; i < 64; i++) {
                const S1 = rightRotate(e, 6) ^ rightRotate(e, 11) ^ rightRotate(e, 25);
                const ch = (e & f) ^ (~e & g);
                const temp1 = (h + S1 + ch + k[i] + w[i]) | 0;
                const S0 = rightRotate(a, 2) ^ rightRotate(a, 13) ^ rightRotate(a, 22);
                const maj = (a & b) ^ (a & c) ^ (b & c);
                const temp2 = (S0 + maj) | 0;

                h = g; g = f; f = e; e = (d + temp1) | 0;
                d = c; c = b; b = a; a = (temp1 + temp2) | 0;
            }

            hash[0] = (hash[0] + a) | 0; hash[1] = (hash[1] + b) | 0;
            hash[2] = (hash[2] + c) | 0; hash[3] = (hash[3] + d) | 0;
            hash[4] = (hash[4] + e) | 0; hash[5] = (hash[5] + f) | 0;
            hash[6] = (hash[6] + g) | 0; hash[7] = (hash[7] + h) | 0;
        }

        return hash.map(function (v) {
            return (v >>> 0).toString(16).padStart(8, '0');
        }).join('');
    }

    async function sha256Hex(text) {
        if (window.crypto && window.crypto.subtle && typeof TextEncoder !== 'undefined') {
            const data = new TextEncoder().encode(text);
            const digest = await window.crypto.subtle.digest('SHA-256', data);
            return Array.from(new Uint8Array(digest), function (b) {
                return b.toString(16).padStart(2, '0');
            }).join('');
        }
        return sha256Fallback(text);
    }

    /* ---------------------------------------------------------------
     * 2. SESSIE-GEBONDEN DATASET (GEEN HARDCODED FLAGS OF WACHTWOORDEN)
     * --------------------------------------------------------------- */
    const sessionSalt = randomHex(16);
    const expectedHashes = {};

    // Genereer unieke flags per sessie (staan niet in de broncode)
    const f1 = 'CTF{sql_login_' + randomHex(4) + '}';
    const f2 = 'CTF{hidden_rows_' + randomHex(4) + '}';
    const f3 = 'CTF{sql_comment_' + randomHex(4) + '}';
    const f4 = 'CTF{union_select_' + randomHex(4) + '}';

    const hashesReady = Promise.all([
        sha256Hex(sessionSalt + ':' + f1.toLowerCase()),
        sha256Hex(sessionSalt + ':' + f2.toLowerCase()),
        sha256Hex(sessionSalt + ':' + f3.toLowerCase()),
        sha256Hex(sessionSalt + ':' + f4.toLowerCase())
    ]).then(function (hashes) {
        expectedHashes[1] = hashes[0];
        expectedHashes[2] = hashes[1];
        expectedHashes[3] = hashes[2];
        expectedHashes[4] = hashes[3];
    });

    // Willekeurige wachtwoorden zodat inloggen alleen lukt via echte SQL-injectie
    const seedData = {
        gebruikers: [
            { id: 1, gebruikersnaam: 'admin',     wachtwoord: 'pw_' + randomHex(10), rol: 'beheerder',  geheim: f1 },
            { id: 2, gebruikersnaam: 'stage',     wachtwoord: 'pw_' + randomHex(6),  rol: 'stagiair',   geheim: 'Geen bijzonderheden' },
            { id: 3, gebruikersnaam: 'directeur', wachtwoord: 'pw_' + randomHex(10), rol: 'directeur',  geheim: f3 },
            { id: 4, gebruikersnaam: 'lisa',      wachtwoord: 'pw_' + randomHex(6),  rol: 'medewerker', geheim: 'Geen bijzonderheden' }
        ],
        producten: [
            { id: 1, naam: 'CyberPhone X',              categorie: 'Telefoons',   prijs: 699,  zichtbaar: 1, beschrijving: 'Standaard zakelijke smartphone' },
            { id: 2, naam: 'CyberBook Air',             categorie: 'Laptops',     prijs: 1199, zichtbaar: 1, beschrijving: 'Lichte werklaptop voor medewerkers' },
            { id: 3, naam: 'CyberWatch 2',              categorie: 'Accessoires', prijs: 249,  zichtbaar: 1, beschrijving: 'Smartwatch met meldingen' },
            { id: 4, naam: 'Project Quantum (GEHEIM)', categorie: 'Prototype',   prijs: 9999, zichtbaar: 0, beschrijving: 'Geheim prototype! Flag: ' + f2 }
        ],
        medewerkers: [
            { id: 1, naam: 'Sanne de Vries',    afdeling: 'ICT' },
            { id: 2, naam: 'Bram Jansen',       afdeling: 'ICT' },
            { id: 3, naam: 'Youssef El Amrani', afdeling: 'HR' },
            { id: 4, naam: 'Lotte Bakker',      afdeling: 'Marketing' }
        ],
        geheimen: [
            { id: 1, titel: 'Kluiscode Hoofdkantoor', waarde: String(1000 + Math.floor(Math.random() * 9000)) + '-' + String(1000 + Math.floor(Math.random() * 9000)) },
            { id: 2, titel: 'Master Flag',            waarde: f4 }
        ]
    };

    /* ---------------------------------------------------------------
     * 3. ANTI-INSPECT / ANTI-COPY DREMPELS (MET BEHOUD VAN USABILITY)
     * --------------------------------------------------------------- */
    let toastTimer = null;
    function showGuardNotice(message) {
        const toast = document.getElementById('guard-toast');
        if (!toast) return;
        toast.textContent = message;
        toast.classList.add('show');
        clearTimeout(toastTimer);
        toastTimer = setTimeout(function () {
            toast.classList.remove('show');
        }, 2400);
    }

    function isCopyFriendlyTarget(el) {
        if (!el || !el.closest) return false;
        return Boolean(el.closest('input, textarea, .flag-pill, .data-table, .code-inline'));
    }

    function setupInspectionGuard() {
        document.addEventListener('contextmenu', function (e) {
            if (!isCopyFriendlyTarget(e.target)) {
                e.preventDefault();
                showGuardNotice('Broncode inspecteren is uitgeschakeld voor dit lab.');
            }
        });

        document.addEventListener('keydown', function (e) {
            const key = (e.key || '').toLowerCase();
            const ctrlOrMeta = e.ctrlKey || e.metaKey;
            const inInput = Boolean(e.target && e.target.closest && e.target.closest('input, textarea'));

            // Blokkeer F12, Ctrl/Cmd+Shift+I/J/C, Ctrl/Cmd+U, Ctrl/Cmd+S
            const isDevToolsShortcut =
                e.key === 'F12' ||
                (ctrlOrMeta && e.shiftKey && (key === 'i' || key === 'j' || key === 'c')) ||
                (ctrlOrMeta && e.altKey && (key === 'i' || key === 'j' || key === 'c' || key === 'u')) ||
                (ctrlOrMeta && (key === 'u' || key === 's'));

            if (isDevToolsShortcut) {
                e.preventDefault();
                e.stopPropagation();
                showGuardNotice('Broncode-sneltoetsen zijn uitgeschakeld voor dit lab.');
                return;
            }

            // Blokkeer Ctrl/Cmd+A buiten invoervelden om bulk-kopiëren te voorkomen
            if (ctrlOrMeta && key === 'a' && !inInput) {
                e.preventDefault();
            }
        }, true);
    }

    /* ---------------------------------------------------------------
     * 4. LOKALE JAVASCRIPT FALLBACK-SQL-ENGINE (Voor offline gebruik)
     * --------------------------------------------------------------- */
    function createFallbackSQL(dataSource) {
        function stripSqlComment(sql) {
            let inString = false;
            for (let i = 0; i < sql.length; i++) {
                if (sql[i] === "'") {
                    inString = !inString;
                } else if (!inString && sql[i] === '-' && sql[i + 1] === '-') {
                    return sql.slice(0, i).trim();
                }
            }
            if (inString) {
                throw new Error("unrecognized token: niet-afgesloten aanhalingsteken (')");
            }
            return sql.trim();
        }

        function resolveOperand(token, row) {
            if (/^'(.*)'$/.test(token)) {
                return token.slice(1, -1);
            }
            if (/^-?\d+(\.\d+)?$/.test(token)) {
                return Number(token);
            }
            if (Object.prototype.hasOwnProperty.call(row, token)) {
                return row[token];
            }
            throw new Error('no such column: ' + token);
        }

        function evalAtom(expr, row) {
            const trimmed = expr.trim().replace(/^\((.*)\)$/, '$1').trim();
            const eqMatch = trimmed.match(/^(.+?)\s*=\s*(.+)$/);
            if (!eqMatch) {
                if (/^(1|true)$/i.test(trimmed)) return true;
                if (/^(0|false)$/i.test(trimmed)) return false;
                throw new Error('near "' + trimmed + '": syntax error');
            }
            const left = resolveOperand(eqMatch[1].trim(), row);
            const right = resolveOperand(eqMatch[2].trim(), row);
            return String(left) === String(right);
        }

        function splitTopLevel(str, keywordRegex) {
            const parts = [];
            let inString = false;
            let current = '';
            let i = 0;
            while (i < str.length) {
                if (str[i] === "'") {
                    inString = !inString;
                    current += str[i];
                    i++;
                    continue;
                }
                if (!inString) {
                    const sub = str.slice(i);
                    const m = sub.match(keywordRegex);
                    if (m) {
                        parts.push(current.trim());
                        current = '';
                        i += m[0].length;
                        continue;
                    }
                }
                current += str[i];
                i++;
            }
            parts.push(current.trim());
            return parts;
        }

        function evalWhere(whereClause, row) {
            if (!whereClause) return true;
            const orParts = splitTopLevel(whereClause, /^\s+OR\s+/i);
            for (let i = 0; i < orParts.length; i++) {
                const andParts = splitTopLevel(orParts[i], /^\s+AND\s+/i);
                let andResult = true;
                for (let j = 0; j < andParts.length; j++) {
                    if (!evalAtom(andParts[j], row)) {
                        andResult = false;
                        break;
                    }
                }
                if (andResult) return true;
            }
            return false;
        }

        function executeSingleSelect(query) {
            const match = query.match(/^SELECT\s+(.+?)\s+FROM\s+([a-zA-Z_][a-zA-Z0-9_]*)(?:\s+WHERE\s+(.+))?$/i);
            if (!match) {
                throw new Error('syntax error near "' + query.slice(0, 28) + '"');
            }
            const colsRaw = match[1].trim();
            const tableName = match[2].toLowerCase();
            const whereClause = match[3] ? match[3].trim() : '';

            if (!dataSource[tableName]) {
                throw new Error('no such table: ' + tableName);
            }

            const rows = dataSource[tableName];
            const allCols = rows.length ? Object.keys(rows[0]) : [];
            const selectedCols = colsRaw === '*'
                ? allCols
                : colsRaw.split(',').map(function (c) { return c.trim(); });

            selectedCols.forEach(function (col) {
                if (!/^'.*'$/.test(col) && !/^\d+$/.test(col) && allCols.indexOf(col) === -1) {
                    throw new Error('no such column: ' + col);
                }
            });

            const filtered = rows.filter(function (row) {
                return evalWhere(whereClause, row);
            });

            const values = filtered.map(function (row) {
                return selectedCols.map(function (col) {
                    if (/^'.*'$/.test(col)) return col.slice(1, -1);
                    if (/^\d+$/.test(col)) return Number(col);
                    return row[col];
                });
            });

            return { columns: selectedCols, values: values };
        }

        return {
            exec: function (rawSql) {
                const cleaned = stripSqlComment(rawSql).replace(/;+\s*$/, '');
                const unionParts = splitTopLevel(cleaned, /^\s+UNION(?:\s+ALL)?\s+/i);

                const firstResult = executeSingleSelect(unionParts[0]);
                let combinedValues = firstResult.values.slice();

                for (let i = 1; i < unionParts.length; i++) {
                    const nextResult = executeSingleSelect(unionParts[i]);
                    if (nextResult.columns.length !== firstResult.columns.length) {
                        throw new Error('SELECTs to the left and right of UNION do not have the same number of result columns');
                    }
                    combinedValues = combinedValues.concat(nextResult.values);
                }

                if (combinedValues.length === 0) return [];
                return [{ columns: firstResult.columns, values: combinedValues }];
            }
        };
    }

    /* ---------------------------------------------------------------
     * 5. DATABASE-INITIALISATIE (sql.js WebAssembly + Fallback)
     * --------------------------------------------------------------- */
    let activeDb = createFallbackSQL(seedData);

    function loadScriptWithTimeout(src, timeoutMs) {
        return new Promise(function (resolve, reject) {
            const script = document.createElement('script');
            script.src = src;
            script.async = true;

            const timer = setTimeout(function () {
                reject(new Error('CDN timeout'));
            }, timeoutMs);

            script.onload = function () {
                clearTimeout(timer);
                resolve();
            };
            script.onerror = function () {
                clearTimeout(timer);
                reject(new Error('CDN niet bereikbaar'));
            };
            document.head.appendChild(script);
        });
    }

    async function initDatabase() {
        const statusEl = document.getElementById('db-status');
        const cdnBase = 'https://cdnjs.cloudflare.com/ajax/libs/sql.js/1.10.3/';

        try {
            await loadScriptWithTimeout(cdnBase + 'sql-wasm.js', 4000);
            if (typeof window.initSqlJs !== 'function') {
                throw new Error('initSqlJs niet gevonden');
            }

            const SQL = await window.initSqlJs({
                locateFile: function (file) {
                    return cdnBase + file;
                }
            });

            const db = new SQL.Database();
            db.run(`
                CREATE TABLE gebruikers (id INTEGER PRIMARY KEY, gebruikersnaam TEXT, wachtwoord TEXT, rol TEXT, geheim TEXT);
                CREATE TABLE producten (id INTEGER PRIMARY KEY, naam TEXT, categorie TEXT, prijs INTEGER, zichtbaar INTEGER, beschrijving TEXT);
                CREATE TABLE medewerkers (id INTEGER PRIMARY KEY, naam TEXT, afdeling TEXT);
                CREATE TABLE geheimen (id INTEGER PRIMARY KEY, titel TEXT, waarde TEXT);
            `);

            const insUser = db.prepare('INSERT INTO gebruikers VALUES (?, ?, ?, ?, ?)');
            seedData.gebruikers.forEach(function (r) {
                insUser.run([r.id, r.gebruikersnaam, r.wachtwoord, r.rol, r.geheim]);
            });
            insUser.free();

            const insProd = db.prepare('INSERT INTO producten VALUES (?, ?, ?, ?, ?, ?)');
            seedData.producten.forEach(function (r) {
                insProd.run([r.id, r.naam, r.categorie, r.prijs, r.zichtbaar, r.beschrijving]);
            });
            insProd.free();

            const insEmp = db.prepare('INSERT INTO medewerkers VALUES (?, ?, ?)');
            seedData.medewerkers.forEach(function (r) {
                insEmp.run([r.id, r.naam, r.afdeling]);
            });
            insEmp.free();

            const insSec = db.prepare('INSERT INTO geheimen VALUES (?, ?, ?)');
            seedData.geheimen.forEach(function (r) {
                insSec.run([r.id, r.titel, r.waarde]);
            });
            insSec.free();

            activeDb = db;

            // Wis de losse JS-kopie uit het geheugen nu SQLite WASM actief is
            Object.keys(seedData).forEach(function (k) {
                seedData[k] = [];
            });

            statusEl.textContent = 'DB: SQLite (WASM)';
            statusEl.classList.add('ready');
        } catch (err) {
            statusEl.textContent = 'DB: Lokale JS-engine';
            statusEl.classList.add('ready');
        }
    }

    /* ---------------------------------------------------------------
     * 6. HULPFUNCTIES VOOR VEILIGE HTML & TABELWEERGAVE
     * --------------------------------------------------------------- */
    function escapeHtml(str) {
        return String(str)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }

    function renderTable(columns, values) {
        const headers = columns.map(function (c) {
            return '<th>' + escapeHtml(c) + '</th>';
        }).join('');

        const rows = values.map(function (row) {
            const cells = row.map(function (cell) {
                return '<td>' + escapeHtml(cell) + '</td>';
            }).join('');
            return '<tr>' + cells + '</tr>';
        }).join('');

        return '<div class="table-wrap"><table class="data-table"><thead><tr>' + headers + '</tr></thead><tbody>' + rows + '</tbody></table></div>';
    }

    function renderSqlError(err) {
        return '<div class="alert alert-danger"><strong>SQL-fout:</strong> ' + escapeHtml(err.message || err) + '<br><span style="font-size:0.78rem;">Controleer je aanhalingstekens of SQL-syntax in het zwarte query-blok hierboven.</span></div>';
    }

    function runQuery(sql) {
        return activeDb.exec(sql);
    }

    /* ---------------------------------------------------------------
     * 7. LIVE SQL-QUERY PREVIEWS (MET INPUT-HIGHLIGHTING)
     * --------------------------------------------------------------- */
    function updatePreview1() {
        const u = escapeHtml(document.getElementById('m1-user').value);
        const p = escapeHtml(document.getElementById('m1-pass').value);
        document.getElementById('sql-preview-1').innerHTML =
            '<span class="sql-kw">SELECT</span> * <span class="sql-kw">FROM</span> gebruikers ' +
            '<span class="sql-kw">WHERE</span> gebruikersnaam = \'<span class="sql-input-hl">' + u + '</span>\' ' +
            '<span class="sql-kw">AND</span> wachtwoord = \'<span class="sql-input-hl">' + p + '</span>\'';
    }

    function updatePreview2() {
        const q = escapeHtml(document.getElementById('m2-search').value);
        document.getElementById('sql-preview-2').innerHTML =
            '<span class="sql-kw">SELECT</span> naam, categorie, prijs, beschrijving <span class="sql-kw">FROM</span> producten ' +
            '<span class="sql-kw">WHERE</span> naam = \'<span class="sql-input-hl">' + q + '</span>\' ' +
            '<span class="sql-kw">AND</span> zichtbaar = 1';
    }

    function updatePreview3() {
        const u = escapeHtml(document.getElementById('m3-user').value);
        const p = escapeHtml(document.getElementById('m3-pass').value);
        document.getElementById('sql-preview-3').innerHTML =
            '<span class="sql-kw">SELECT</span> * <span class="sql-kw">FROM</span> gebruikers ' +
            '<span class="sql-kw">WHERE</span> gebruikersnaam = \'<span class="sql-input-hl">' + u + '</span>\' ' +
            '<span class="sql-kw">AND</span> wachtwoord = \'<span class="sql-input-hl">' + p + '</span>\'';
    }

    function updatePreview4() {
        const d = escapeHtml(document.getElementById('m4-dept').value);
        document.getElementById('sql-preview-4').innerHTML =
            '<span class="sql-kw">SELECT</span> naam, afdeling <span class="sql-kw">FROM</span> medewerkers ' +
            '<span class="sql-kw">WHERE</span> afdeling = \'<span class="sql-input-hl">' + d + '</span>\'';
    }

    /* ---------------------------------------------------------------
     * 8. MODULE-HANDLERS (ONVEILIGE QUERIES VOOR EDUCATIEVE DEMO)
     * --------------------------------------------------------------- */
    function setupModules() {
        ['m1-user', 'm1-pass'].forEach(function (id) {
            document.getElementById(id).addEventListener('input', updatePreview1);
        });
        document.getElementById('m2-search').addEventListener('input', updatePreview2);
        ['m3-user', 'm3-pass'].forEach(function (id) {
            document.getElementById(id).addEventListener('input', updatePreview3);
        });
        document.getElementById('m4-dept').addEventListener('input', updatePreview4);

        updatePreview1();
        updatePreview2();
        updatePreview3();
        updatePreview4();

        // Module 1: Beheerderslogin
        document.getElementById('form-1').addEventListener('submit', function (e) {
            e.preventDefault();
            const user = document.getElementById('m1-user').value;
            const pass = document.getElementById('m1-pass').value;
            const out = document.getElementById('result-1');

            const sql = "SELECT * FROM gebruikers WHERE gebruikersnaam = '" + user + "' AND wachtwoord = '" + pass + "'";
            try {
                const res = runQuery(sql);
                if (res.length > 0 && res[0].values.length > 0) {
                    const cols = res[0].columns;
                    const firstRow = res[0].values[0];
                    const idxName = cols.indexOf('gebruikersnaam');
                    const idxRole = cols.indexOf('rol');
                    const idxSecret = cols.indexOf('geheim');

                    out.innerHTML =
                        '<div class="alert alert-success">' +
                        '<strong>Ingelogd als:</strong> ' + escapeHtml(firstRow[idxName]) + ' (' + escapeHtml(firstRow[idxRole]) + ')<br>' +
                        '<span>Geheim bericht:</span><br>' +
                        '<span class="flag-pill">' + escapeHtml(firstRow[idxSecret]) + '</span>' +
                        '</div>';
                } else {
                    out.innerHTML = '<div class="alert alert-warning">Inloggen mislukt: geen overeenkomende gebruiker gevonden.</div>';
                }
            } catch (err) {
                out.innerHTML = renderSqlError(err);
            }
        });

        // Module 2: Productcatalogus
        document.getElementById('form-2').addEventListener('submit', function (e) {
            e.preventDefault();
            const term = document.getElementById('m2-search').value;
            const out = document.getElementById('result-2');

            const sql = "SELECT naam, categorie, prijs, beschrijving FROM producten WHERE naam = '" + term + "' AND zichtbaar = 1";
            try {
                const res = runQuery(sql);
                if (res.length > 0 && res[0].values.length > 0) {
                    out.innerHTML = renderTable(res[0].columns, res[0].values);
                } else {
                    out.innerHTML = '<div class="alert alert-info">Geen zichtbare producten gevonden voor deze zoekopdracht.</div>';
                }
            } catch (err) {
                out.innerHTML = renderSqlError(err);
            }
        });

        // Module 3: Directie-portaal
        document.getElementById('form-3').addEventListener('submit', function (e) {
            e.preventDefault();
            const user = document.getElementById('m3-user').value;
            const pass = document.getElementById('m3-pass').value;
            const out = document.getElementById('result-3');

            const sql = "SELECT * FROM gebruikers WHERE gebruikersnaam = '" + user + "' AND wachtwoord = '" + pass + "'";
            try {
                const res = runQuery(sql);
                if (res.length > 0 && res[0].values.length > 0) {
                    const cols = res[0].columns;
                    const firstRow = res[0].values[0];
                    const username = firstRow[cols.indexOf('gebruikersnaam')];
                    const role = firstRow[cols.indexOf('rol')];
                    const secret = firstRow[cols.indexOf('geheim')];

                    if (role === 'directeur') {
                        out.innerHTML =
                            '<div class="alert alert-success">' +
                            '<strong>Welkom in het Directie-dashboard!</strong><br>' +
                            '<span class="flag-pill">' + escapeHtml(secret) + '</span>' +
                            '</div>';
                    } else {
                        out.innerHTML =
                            '<div class="alert alert-warning">' +
                            'Je bent ingelogd als <strong>' + escapeHtml(username) + '</strong>, maar voor dit portaal heb je het account <strong>directeur</strong> nodig! ' +
                            'Tip: gebruik <span class="code-inline">--</span> om het wachtwoord-gedeelte uit te schakelen.' +
                            '</div>';
                    }
                } else {
                    out.innerHTML = '<div class="alert alert-warning">Geen toegang: onjuiste combinatie van gebruikersnaam en wachtwoord.</div>';
                }
            } catch (err) {
                out.innerHTML = renderSqlError(err);
            }
        });

        // Module 4: Medewerkers zoeken
        document.getElementById('form-4').addEventListener('submit', function (e) {
            e.preventDefault();
            const dept = document.getElementById('m4-dept').value;
            const out = document.getElementById('result-4');

            const sql = "SELECT naam, afdeling FROM medewerkers WHERE afdeling = '" + dept + "'";
            try {
                const res = runQuery(sql);
                if (res.length > 0 && res[0].values.length > 0) {
                    out.innerHTML = renderTable(res[0].columns, res[0].values);
                } else {
                    out.innerHTML = '<div class="alert alert-info">Geen medewerkers gevonden voor deze afdeling (probeer ICT, HR of Marketing).</div>';
                }
            } catch (err) {
                out.innerHTML = renderSqlError(err);
            }
        });
    }

    /* ---------------------------------------------------------------
     * 9. HASH-GEBASEERDE FLAG-VALIDATIE, VOORTGANG & SCHEMA-TOGGLE
     * --------------------------------------------------------------- */
    const STORAGE_KEY = 'cybertech_sqli_solved_v2';
    const VALID_MODULES = [1, 2, 3, 4];
    let solvedSet = new Set();

    function loadProgress() {
        try {
            const raw = localStorage.getItem(STORAGE_KEY);
            if (raw) {
                const arr = JSON.parse(raw);
                if (Array.isArray(arr)) {
                    arr.forEach(function (id) {
                        if (VALID_MODULES.indexOf(id) !== -1) solvedSet.add(id);
                    });
                }
            }
        } catch (err) {
            // Negeer storage-fouten in beperkte iframes
        }
        refreshProgressUI();
    }

    function saveProgress() {
        try {
            localStorage.setItem(STORAGE_KEY, JSON.stringify(Array.from(solvedSet)));
        } catch (err) {
            // Negeer storage-fouten
        }
    }

    function refreshProgressUI() {
        const count = solvedSet.size;
        const percent = Math.round((count / 4) * 100);

        document.getElementById('header-count-num').textContent = String(count);
        document.getElementById('progress-count-text').textContent = String(count);
        document.getElementById('progress-percent-text').textContent = percent + '%';
        document.getElementById('progress-fill').style.width = percent + '%';
        document.getElementById('progress-bar-role').setAttribute('aria-valuenow', String(count));

        const headerCounter = document.getElementById('header-counter');
        const celebration = document.getElementById('celebration-banner');

        if (count === 4) {
            headerCounter.classList.add('complete');
            celebration.classList.remove('hidden');
        } else {
            headerCounter.classList.remove('complete');
            celebration.classList.add('hidden');
        }

        VALID_MODULES.forEach(function (id) {
            const card = document.getElementById('card-' + id);
            const badge = document.getElementById('status-' + id);
            if (solvedSet.has(id)) {
                card.classList.add('solved');
                badge.textContent = '✓ Opgelost';
                badge.className = 'status-tag tag-solved';
            } else {
                card.classList.remove('solved');
                badge.textContent = 'Niet opgelost';
                badge.className = 'status-tag tag-pending';
            }
        });
    }

    function setupControls() {
        const schemaBtn = document.getElementById('toggle-schema-btn');
        const schemaPanel = document.getElementById('schema-panel');
        schemaBtn.addEventListener('click', function () {
            const isHidden = schemaPanel.classList.toggle('hidden');
            schemaBtn.setAttribute('aria-expanded', String(!isHidden));
            schemaBtn.textContent = isHidden ? 'Bekijk Database-schema' : 'Verberg Database-schema';
        });

        // Per-module flag-validatie via SHA-256 hashvergelijking
        document.querySelectorAll('form[data-flag-module]').forEach(function (form) {
            form.addEventListener('submit', async function (e) {
                e.preventDefault();
                const modId = Number(form.getAttribute('data-flag-module'));
                const input = document.getElementById('flag-input-' + modId);
                const msg = document.getElementById('flag-msg-' + modId);
                const val = input.value.trim().toLowerCase();

                if (!val) {
                    msg.className = 'alert alert-warning';
                    msg.textContent = 'Vul eerst een flag in (bijv. CTF{...}).';
                    return;
                }

                await hashesReady;
                const candidateHash = await sha256Hex(sessionSalt + ':' + val);

                if (candidateHash === expectedHashes[modId]) {
                    solvedSet.add(modId);
                    saveProgress();
                    refreshProgressUI();
                    msg.className = 'alert alert-success';
                    msg.textContent = 'Correct! Module ' + modId + ' is afgevinkt.';
                } else {
                    msg.className = 'alert alert-danger';
                    msg.textContent = 'Onjuiste flag voor deze module. Controleer je invoer.';
                }
            });
        });

        document.getElementById('reset-progress-btn').addEventListener('click', function () {
            solvedSet.clear();
            try {
                localStorage.removeItem(STORAGE_KEY);
            } catch (err) {
                // Negeer
            }
            VALID_MODULES.forEach(function (id) {
                document.getElementById('flag-input-' + id).value = '';
                const msg = document.getElementById('flag-msg-' + id);
                msg.className = 'alert hidden';
                msg.textContent = '';
            });
            refreshProgressUI();
        });
    }

    /* ---------------------------------------------------------------
     * 10. START APPLICATIE
     * --------------------------------------------------------------- */
    function boot() {
        setupInspectionGuard();
        setupModules();
        setupControls();
        loadProgress();
        initDatabase();
    }

    if (document.readyState === 'loading') {
        window.addEventListener('DOMContentLoaded', boot);
    } else {
        boot();
    }
})();
