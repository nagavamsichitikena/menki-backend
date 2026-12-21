# Tournament registration setup

1. Apply `migrations/001_tournaments.sql` and `migrations/002_user_email.sql` to the MySQL database configured for the backend.
2. Create an administrator account by setting an existing trusted user's `role` to `admin`. The user's role must support the `admin` value. For example:

   ```sql
   UPDATE users SET role = 'admin' WHERE phone_number = 'YOUR_TRUSTED_ACCOUNT_PHONE';
   ```

3. Have that user log out and back in so the new role is included in their access token.
4. Open **Manage Tournaments** on the tournament section to create and maintain events. Existing hard-coded sample cards are not automatically inserted because they do not have exact event dates.

New player profiles require a unique email address, which is also prefilled as the captain contact email during tournament registration. Existing profiles can continue to enter a contact email on the tournament form.

Tournament registrations are captain-only and require a team of 4–5 members. The registration API serializes bookings per tournament and caps each event at 16 unique teams. Admins can view team captains and rosters, review registered teams and their contact details, and export each tournament's registrations as an Excel workbook.
