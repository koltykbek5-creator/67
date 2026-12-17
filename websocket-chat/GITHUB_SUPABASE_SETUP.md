# GitHub Pages + Supabase

1. Создайте проект Supabase и выполните `supabase/schema.sql` в **SQL Editor**.
2. В `supabase-config.js` укажите API URL в формате `https://PROJECT_REF.supabase.co/functions/v1/api` и Publishable Key из Supabase → **Settings → API**.
3. В GitHub создайте пустой репозиторий с веткой `main` и загрузите исходники. `.gitignore` исключает `node_modules`, старые JSON-данные и загруженные видео.
4. В GitHub → **Settings → Pages** выберите **GitHub Actions** как источник публикации.
5. В GitHub → **Settings → Secrets and variables → Actions** добавьте secrets:
   - `SUPABASE_ACCESS_TOKEN` — Personal Access Token из Supabase.
   - `SUPABASE_PROJECT_REF` — Reference ID проекта.
   - `ALLOWED_ORIGIN` — `https://ВАШ-ЛОГИН.github.io`.
   - `ADMIN_LOGIN` — логин администратора.
   - `ADMIN_PASSWORD` — пароль администратора длиной минимум 12 символов.
6. Отправьте изменения в `main`. GitHub Actions опубликует сайт и развернёт Edge Function. Проверяйте результат во вкладке **Actions**.

В `supabase-config.js` указывается публичный Publishable Key — его можно публиковать. Service Role Key остаётся на стороне Supabase и не добавляется в репозиторий или страницу.

Публикация создаёт новую базу; содержимое старых файлов `data/*.json` автоматически не переносится. Bucket `media` публичный для чтения медиа, лимит загрузки — 50 МБ; таблицы закрыты RLS и доступны только через Edge Function.
