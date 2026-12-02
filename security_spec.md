# AppranVIT Firestore Security Specification (Phase 0)

## 1. Data Invariants
1. **Strict Ownership**: Every `/users/{userId}`, `/users/{userId}/chats/{chatId}`, `/users/{userId}/chats/{chatId}/messages/{messageId}`, and `/users/{userId}/notes/{noteId}` belongs exclusively to `request.auth.uid == userId`. No student can read, list, create, update, or delete another student's data.
2. **Verified Google Sign-In**: All Firestore operations require `request.auth != null` and `request.auth.token.email_verified == true`.
3. **Master Gate**: Every `chats` and `notes` write verifies `/users/{userId}` exists and `uid == request.auth.uid`; every `messages` write verifies both `/users/{userId}` and `/users/{userId}/chats/{chatId}` exist and belong to `request.auth.uid`.
4. **Immutable Ownership & Timestamps**: `uid`, `userId`, `chatId`, `subjectId`, `sourceType`, `role`, `text`, and `createdAt` cannot be modified after creation. Messages only allow updating `reported` from `false` to `true`.
5. **Bounded Payloads**: All IDs match `^[a-zA-Z0-9_-]+$` (`<= 128`), `programme <= 80`, `semester <= 40`, `enrolledSubjects` allows only `['physics', 'beee', 'calculus', 'python']` (`<= 4`), `dailyGoalTarget` is an integer `1..100` when present, `chats`/`messages`/`notes`/`sharedNotes` `subjectId` allows only `['physics', 'beee', 'calculus', 'python', 'sheldon']`, `title` `1..120`, `text` `1..15000`, `calculations.size() <= 10`, `sources.size() <= 6`, `moduleName` `1..100`, `fileName` `1..160`, and `note.content` `1..60000`.
6. **Public Shared Library Isolation**: `/sharedNotes/{noteId}` documents contain zero PII (`isPublic == true` strictly enforced on reads), and `create`/`update`/`delete` are strictly locked to the verified maintainer (`request.auth.token.email == 'tnaidoo1909@gmail.com' && request.auth.token.email_verified == true`).
7. **Announcements RBAC & Safe Metadata**: `/announcements/{announcementId}` documents are publicly readable (`isPublic == true`) with zero PII (`postedBy` holds a role label, `authorUid` holds Firebase UID), `linkUrl` (when present) must match `^https?://.*`, and `create`/`update`/`delete` are restricted strictly to the verified admin or verified UIDs explicitly listed in `/announcementModerators/{uid}`.
8. **Moderator Roster Isolation**: `/announcementModerators/{userId}` contains zero PII (`uid`, `roleLabel`, `addedBy`, `createdAt`), can be read only by that user (`get` when `uid == request.auth.uid`) or the verified admin, can be listed/created/updated/deleted strictly by the verified admin (`tnaidoo1909@gmail.com` with `email_verified == true`).

## 2. The "Dirty Dozen" Adversarial Payloads (Must Return PERMISSION_DENIED)
1. Unauthenticated read on `/users/studentA`.
2. Cross-student read on `/users/studentB` authenticated as `studentA`.
3. Profile create with `email_verified = false`.
4. Profile create with shadow field `isAdmin: true`.
5. Profile create with `enrolledSubjects` containing 6 items or invalid subject `'biology'`.
6. Profile update attempting to mutate immutable `createdAt` or `uid`.
7. Cross-student `list` query on `/users/studentB/chats` authenticated as `studentA`.
8. Chat create without parent `/users/{userId}` document (Master Gate check).
9. Chat update attempting to change `subjectId` or set `questionCount: -5`.
10. Message create with `text.size() == 20000` (DoW payload).
11. Message create with `reported: true` at creation time.
12. Message update attempting to change `text` or flip `reported` from `true` back to `false`.
13. Note create for `/users/studentB/notes/n1` authenticated as `studentA` or with `content.size() > 60000`.
14. Note update attempting to change `sourceType` or `subjectId` or inject shadow fields.
15. Non-admin student attempting to create, update, or delete `/sharedNotes/sn1`.
16. Unverified email spoofing `tnaidoo1909@gmail.com` attempting to create `/sharedNotes/sn1`, or admin setting `isPublic: false` / shadow field.
17. Profile update attempting to set out-of-bounds `dailyGoalTarget: 500` or `0`.
18. Regular verified student attempting to create, update, or delete `/announcements/a1`.
19. Moderator attempting to create `/announcements/a2` with `javascript:alert(1)` in `linkUrl` or an invalid `category` / shadow field.
20. Student attempting to self-assign moderator role by creating `/announcementModerators/studentA`.
21. Cross-user read or public `list` on `/announcementModerators` by a non-admin student.
22. Moderator attempting to mutate immutable `authorUid` or `createdAt` on `/announcements/a1`.
