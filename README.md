# Matematik20 Video Monitoring Platformasi

## Imkoniyatlar
- Foydalanuvchilar uchun ro'yxatdan o'tish va parol bilan kirish (`PBKDF2-SHA256` xeshlash + token).
- Admin paneli (maxfiy kod: `Matematik20`, muhit o'zgaruvchisi `ADMIN_CODE` orqali o'zgartiriladi).
- Video joylash: kompyuterdan fayl yuklash (`MP4`, `WEBM`, `MOV`, `OGG`, `M4V` — `uploads/` papkasiga) yoki YouTube/MP4 havola.
- Video o'chirish (yuklangan fayl ham diskdan tozalanadi).
- Real vaqtda ko'rish vaqtini yozib borish (`SQLite` bazasi: `data/monitoring.db`).
- Admin panelda alohida tahlillar:
  - **Foydalanuvchilar kesimida** (har bir foydalanuvchi qaysi videoga qancha vaqt sarflagani)
  - **Videolar kesimida** (har bir videoni kim qancha vaqt ko'rgani)
  - **Batafsil log** (kim, qachon, necha soniya)

## Ishga tushirish (lokal)
```bash
pip install -r requirements.txt
python app.py
```
Brauzerda `http://127.0.0.1:5000` ni oching.
- Demo foydalanuvchi: `sardor` / `1234`
- Admin kodi: `Matematik20`

## Serverga (Render / Railway / VPS) yuklash
- **Build Command:** `pip install -r requirements.txt`
- **Start Command:** `gunicorn app:app --workers 2 --threads 4 --timeout 120`
- **Persistent Disk** ulash tavsiya etiladi (`data/` va `uploads/` papkalari saqlanishi uchun).
