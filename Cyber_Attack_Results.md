# תוצאות התקפות הסייבר — Comunication_LTD (`Cyber_Attack_Results`)

מסמך זה מרכז את **תוצאות ההתקפות בפועל** שבוצעו על שתי גרסאות המערכת:
- 🔴 **גרסה פגיעה (`vulnerable_version`)** — פורט `5001` (`http://127.0.0.1:5001`)
- 🟢 **גרסה מאובטחת (`secure_version`)** — פורט `5002` (`http://127.0.0.1:5002`)

---

## טבלת סיכום תוצאות ההתקפות

| # | מסך / נקודת קצה | סוג ההתקפה | פיילוד (Payload) | 🔴 תוצאה בגרסה הפגיעה (Port 5001) | 🟢 תוצאה בגרסה המאובטחת (Port 5002) |
| :-: | :--- | :--- | :--- | :--- | :--- |
| **1** | `/login` | SQLi — Authentication Bypass | `admin_cyber' --` | **התקפה הצליחה:** כניסה מלאה כ-Admin ללא סיסמה ועקיפת מנגנון הנעילה | **נחסם:** השאילתה מפורמטת (`?`) ומחפשת את המחרוזת כטקסט רגיל — התחברות נדחית |
| **2** | `/login` | SQLi — Blind Tautology | `' OR 1=1 --` | **התקפה הצליחה:** התחברות למשתמש הראשון בטבלה (`admin_cyber`) ללא ידיעת שם משתמש | **נחסם:** Parameterized Query מחזיר 0 רשומות + הודעת שגיאה גנרית |
| **3** | `/register` | SQLi — Boolean / Error-Based | `test' OR '1'='1` | **התקפה הצליחה:** עקיפת בדיקת קיום משתמש / חשיפת שגיאת SQLite גולמית | **נחסם:** Regex Whitelisting דוחה תווים מיוחדים + Parameterized Query |
| **4** | `/dashboard` | SQLi — UNION Dump (`users`) | `' UNION SELECT u.id, u.username, u.email, u.salt, u.password_hash, 'S', 'P', 'HMAC' FROM users u --` | **התקפה הצליחה:** הדלפת כל טבלת `users` (שמות משתמש, מיילים, Salt ו-Hash) ישירות לטבלה במסך | **נחסם:** שאילתת `LIKE ?` מתייחסת לקלט כמחרוזת חיפוש רגילה (0 תוצאות) |
| **5** | `/dashboard` | SQLi — Schema Recon (`sqlite_master`) | `' UNION SELECT 1, type, name, tbl_name, sql, 'Schema', 'SQLite', 'Recon' FROM sqlite_master WHERE type='table' --` | **התקפה הצליחה:** חשיפת הגדרות `CREATE TABLE` של כל 6 טבלאות מסד הנתונים | **נחסם:** Parameterized `LIKE ?` חוסם לחלוטין הזרקת `UNION` |
| **6** | `/delete-customer` | SQLi — Numeric DELETE | `1 OR 1=1` | **התקפה הצליחה:** מחיקת **כל** הלקוחות בטבלת `customers` בפעולה אחת (ללא צורך בגרשיים) | **נחסם:** אימות מספרי קשיח (`^\d+$`) + המרה ל-`int` + Parameterized `DELETE` |
| **7** | `/add-customer` | SQLi — INSERT Subquery | `' \|\| (SELECT username \|\| ':' \|\| password_hash FROM users LIMIT 1) \|\| '` | **התקפה הצליחה:** שליפת `username:password_hash` של המנהל והצגתם בשדה ההערות | **נחסם:** `html.escape()` + Parameterized `INSERT` שומרים את הקלט כטקסט בלבד |
| **8** | `/verify-reset-token` & `/reset-password` | SQLi — SHA-1 Token Bypass | `' OR 1=1 --` / `?token=' OR user_id=1 --` | **התקפה הצליחה:** עקיפת טוקן ה-SHA-1 והדגל `used = 0` והשתלטות על איפוס סיסמת המנהל | **נחסם:** Parameterized Query על `token_sha1 = ? AND used = 0` + מניעת Enumeration |
| **9** | `/dashboard` & `/add-customer` | Stored XSS (`<script>`) | `<script>alert("Stored XSS - Comunication_LTD!");</script>` | **התקפה הצליחה:** הסקריפט נשמר ב-DB ומקפיץ חלון JS בכל טעינת דף (`\| safe`) | **נחסם:** `html.escape()` + Jinja2 Auto-Escaping + כותרת `Content-Security-Policy` |
| **10** | `/dashboard` & `/add-customer` | Stored XSS (`<img>` / `<svg>`) | `<img src=x onerror="alert(1)">` | **התקפה הצליחה:** קוד JS רץ אוטומטית דרך מאפיין `onerror` ללא צורך בתגית `<script>` | **נחסם:** קידוד HTML הופך `<` ל-`&lt;` ו-CSP חוסם הרצת Inline Event Handlers |

---

## פירוט תוצאות ההתקפות המרכזיות

### 1. מתקפת SQL Injection במסך התחברות (`/login`)
- **הפיילוד שהורץ:** `admin_cyber' --` (עם שדה סיסמה ריק).
- **השאילתה שהורצה בפועל ב-SQLite (גרסה פגיעה):**
  ```sql
  SELECT * FROM users WHERE username = 'admin_cyber' --'
  ```
- **תוצאה בגרסה הפגיעה (`5001`):** המערכת החזירה את רשומת `admin_cyber`, דילגה על אימות ה-HMAC-SHA256 והנעילה לאחר 3 ניסיונות, ופתחה סשן מנהל מלא (`התחברות הצליחה באמצעות עקיפת SQL Injection!`).
- **תוצאה בגרסה המאובטחת (`5002`):** השאילתה `SELECT * FROM users WHERE username = ?` חיפשה משתמש בשם המילולי `admin_cyber' --`, לא מצאה התאמה, ודחתה את ההתחברות עם הודעה כללית (`שם משתמש או סיסמה שגויים`).

---

### 2. מתקפת SQL Injection במסך הרשמה (`/register`)
- **הפיילוד שהורץ:** `test' OR '1'='1` (בשדה שם משתמש או אימייל).
- **השאילתה שהורצה בפועל (גרסה פגיעה):**
  ```sql
  SELECT * FROM users WHERE username = 'test' OR '1'='1' OR email = 'a@b.com'
  ```
- **תוצאה בגרסה הפגיעה (`5001`):** תנאי `'1'='1'` החזיר `True` ושיבש את בדיקת קיום המשתמש; הזנת גרש בודד (`attacker'`) גרמה לחשיפת שגיאת `sqlite3.OperationalError` ישירות בממשק.
- **תוצאה בגרסה המאובטחת (`5002`):** אימות ה-Regex (`^[a-zA-Z0-9_\u0590-\u05fe]{3,30}$`) דחה את הקלט מיד לפני הגעה למסד הנתונים, ובנוסף כל שאילתות ה-`SELECT` וה-`INSERT` מוגנות ב-Parameterized Queries.

---

### 3. מתקפת UNION-Based SQL Injection בחיפוש לקוחות (`/dashboard`)
- **הפיילוד שהורץ:**
  ```sql
  ' UNION SELECT u.id, u.username, u.email, u.salt, u.password_hash, 'Sector', 'Package', 'HMAC Dump' FROM users u --
  ```
- **תוצאה בגרסה הפגיעה (`5001`):** טבלת הלקוחות במסך המערכת התמלאה ברשומות מתוך טבלת `users`, כולל `admin_cyber`, `user_israel`, כתובות המייל שלהם, ערכי ה-`salt`, וחתימות ה-`HMAC-SHA256`.
- **תוצאה בגרסה המאובטחת (`5002`):** השאילתה `WHERE c.full_name LIKE ? OR c.identity_number LIKE ?` קיבלה את הפיילוד כפרמטר מחרוזת רגיל והחזירה 0 תוצאות — ללא כל דליפת מידע.

---

### 4. מתקפת SQL Injection בהסרת לקוח (`/delete-customer`)
- **הפיילוד שהורץ:** `1 OR 1=1` (ללא גרשיים כלל).
- **השאילתה שהורצה בפועל (גרסה פגיעה):**
  ```sql
  DELETE FROM customers WHERE id = 1 OR 1=1
  ```
- **תוצאה בגרסה הפגיעה (`5001`):** כל הרשומות בטבלת `customers` נמחקו ממסד הנתונים בפעולה אחת.
- **תוצאה בגרסה המאובטחת (`5002`):** הקלט נבדק מול `^\d+$` ומומר ל-`int` לפני שאילתת `DELETE FROM customers WHERE id = ?` — הפיילוד נחסם מיד עם הודעת אזהרה.

---

### 5. מתקפת SQL Injection במנגנון איפוס סיסמה (`/verify-reset-token` & `/reset-password`)
- **הפיילוד שהורץ:** `' OR 1=1 --` (או גישה ישירה לכתובת `/reset-password?token=' OR user_id=1 --`).
- **תוצאה בגרסה הפגיעה (`5001`):** עקיפת בדיקת טוקן ה-SHA-1 והדגל `used = 0`, המאפשרת לאפס את סיסמת המשתמש ולבטל נעילת חשבון ללא גישה למייל.
- **תוצאה בגרסה המאובטחת (`5002`):** השאילתה מפורמטת עם `?` (`WHERE token_sha1 = ? AND used = 0`) ודוחה כל טוקן שאינו תואם בדיוק לטוקן SHA-1 תקף וחד-פעמי.

---

### 6. מתקפת Stored XSS במסך המערכת (`/dashboard` & `/add-customer`)
- **הפיילודים שהורצו (עם מירכאות כפולות כדי לא לשבור את ה-`INSERT` בגרסה הפגיעה):**
  ```html
  <script>alert("Stored XSS - Comunication_LTD!");</script>
  ```
  ```html
  <img src=x onerror="alert(1)">
  ```
- **תוצאה בגרסה הפגיעה (`5001`):** הפיילוד נשמר במסד הנתונים ורונדר באמצעות `{{ new_customer_name | safe }}` ו-`{{ c[1] | safe }}` — הדפדפן הריץ את קוד ה-JavaScript בכל טעינת דף.
- **תוצאה בגרסה המאובטחת (`5002`):** שלוש שכבות הגנה חסמו את המתקפה לחלוטין:
  1. קידוד תווים מיוחדים בצד השרת (`html.escape()`).
  2. הסרת `| safe` והפעלת Auto-Escaping ב-Jinja2 (התגיות מוצגות כטקסט רגיל על המסך).
  3. כותרת HTTP קשיחה `Content-Security-Policy` החוסמת הרצת Inline Scripts ו-Inline Event Handlers.
