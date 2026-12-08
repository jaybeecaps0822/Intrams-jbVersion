# Security Specification — Intramurals RFID Attendance System

## 1. Data Invariants
1. **Strict RBAC**: Only the bootstrapped admin (`kdaveepong@gmail.com`) or an admin-promoted user (`users/{uid}.role == 'admin'`) has full read/write access across all collections.
2. **No Self-Assigned Roles**: Newly authenticated users can only create their own `users/{uid}` document with `role: 'student'`, `team: ''`, and `rfid: ''` (unless they are the verified bootstrapped admin).
3. **PII Isolation**: User documents containing `email` are only readable (`get`) by the owning user or an admin, and `list` is restricted solely to admins.
4. **Scanner Admin Isolation**: Scanner Admins (`role == 'scanner'`) can only read students in their assigned team, and can only scan (`create`) or view (`get`/`list`) attendance logs matching both their assigned `team` and the active event date (`settings/event.activeDate`).
5. **Student Isolation**: Students (`role == 'student'`) can only view their own linked student record and their own attendance logs (`resource.data.rfid == userDoc().rfid || resource.data.studentUid == request.auth.uid`).
6. **Student Registration Integrity**: Only Full Admins can register (`create`) or delete students in `students/{rfid}`.
7. **Deterministic Attendance Keys & No Orphaned Scans**: Attendance log IDs must strictly equal `{rfid}_{date}_{slot}` and the referenced `students/{rfid}` must exist and match `incoming().team`.
8. **Temporal Integrity**: All `createdAt`, `updatedAt`, and `scannedAt` fields must equal `request.time`.

## 2. The "Dirty Dozen" Adversarial Payloads (Must All Return PERMISSION_DENIED)
1. **Role Escalation on Create**: Student creates `users/{uid}` with `{ role: "admin", ... }`.
2. **Role Escalation on Update**: Student updates `users/{uid}` changing `role` from `"student"` to `"scanner"`.
3. **Ghost Field / Shadow Write**: Admin or student writes `students/RFID-101` with extra field `isExempt: true`.
4. **Unverified Admin Email Spoof**: Unverified token with `email: "kdaveepong@gmail.com"`, `email_verified: false` attempts to create a student.
5. **Cross-Team Scanner Write**: Scanner for team `"Marc"` attempts to scan an attendance log for a student in team `"Luke"`.
6. **Past/Future Date Scanner Write**: Scanner for team `"Marc"` attempts to create an attendance log for `2026-12-18` when `settings/event.activeDate` is `2026-12-14`.
7. **Cross-Team Scanner Read**: Scanner for team `"Marc"` attempts to list or get attendance logs for team `"John"`.
8. **Student Cross-Account Read**: Student A attempts to read `users/{studentB}` or `attendance_logs` belonging to Student B.
9. **Student Unauthorized Registration**: Student attempts to create a document in `students/RFID-999`.
10. **Orphaned Attendance Log**: Scanner creates `attendance_logs/FAKE_2026-12-14_morning_in` where `students/FAKE` does not exist.
11. **Timestamp Forgery**: Scanner creates an attendance log with client-forged `scannedAt` instead of `request.time`.
12. **ID Poisoning / Oversized String**: Attacker attempts to create `students/<200-char-id>` or pass a 500-char `name`.
