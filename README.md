# EoK-web-DBH

## Auth setup (roles + table permissions)

1. Apply auth schema:
   `php setup_auth.php`
2. Create at least one admin user:
   `php create_user.php <username> <password> admin`
3. (Optional) Create a viewer user:
   `php create_user.php <username> <password> viewer`
4. Grant table access to a role:
   `php grant_table_access.php <role> <table|*> <rows:0|1> [pdf:0|1]`

Examples:
- `php grant_table_access.php viewer invoices 1 0`
- `php grant_table_access.php viewer archived_docs 1 1`

Then open `login.php` in the browser and sign in.

## Browser user management

- Page: `manage_users.php`
- Edit page: `edit_user.php?id=<user_id>`
- Required permission: `users.manage` (for example through the `admin` role)

From `manage_users.php` you can:
- create users (username + password)
- set active/inactive
- assign permission roles via checkboxes
- open edit page for existing accounts

## FTP-only setup (no SSH)

1. Edit `install_auth.php` and change:
   `INSTALL_TOKEN = 'CHANGE_THIS_TO_A_LONG_RANDOM_SECRET'`
2. Upload files via FTP.
3. Open `https://your-domain/install_auth.php`.
4. Enter:
   - install token
   - admin username/password
   - optional viewer table grant
5. Submit setup.
6. Delete `install_auth.php` from the server immediately.
7. Open `https://your-domain/login.php` and sign in.
