import 'dotenv/config';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import express, { type NextFunction, type Request, type Response } from 'express';
import {
  GoogleGenAI,
  ThinkingLevel,
  type Content,
  type FunctionDeclaration,
  type GenerateContentParameters,
  type GenerateContentResponse,
  Type,
} from '@google/genai';
import { all, create } from 'mathjs';
import { getApp, getApps, initializeApp, type App as FirebaseAdminApp } from 'firebase-admin/app';
import { getAuth as getAdminAuth } from 'firebase-admin/auth';
import { SUBJECT_MAP, type SubjectId } from './src/data/subjects.ts';

const PORT = Number(process.env.PORT) || 3000;
const IS_PROD = process.env.NODE_ENV === 'production';

const DAILY_PDF_EXTRACT_LIMIT = 40;
const ADMIN_DAILY_PDF_EXTRACT_LIMIT = 250;
const ADMIN_EMAIL = 'tnaidoo1909@gmail.com';
const MAX_PDF_BYTES = 5 * 1024 * 1024;
const MAX_NOTE_CONTENT_CHARS = 60000;
const MAX_NOTES_CONTEXT_CHARS = 64000;
const MAX_FILES_PER_SUBJECT = 50;

const GUEST_COOKIE_NAME = 'appran_guest';
const COOKIE_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString('hex');

function getFirebaseAdminApp(): FirebaseAdminApp | null {
  try {
    const configPath = path.resolve(process.cwd(), 'firebase-applet-config.json');
    if (!fs.existsSync(configPath)) return null;
    const raw = JSON.parse(fs.readFileSync(configPath, 'utf8')) as { projectId?: unknown };
    const projectId = typeof raw.projectId === 'string' ? raw.projectId.trim() : '';
    if (!projectId || projectId === 'remixed-project-id') {
      return null;
    }
    return getApps().length ? getApp() : initializeApp({ projectId });
  } catch {
    return null;
  }
}

const firebaseAdminApp = getFirebaseAdminApp();

// Safe server-side mathjs evaluator (never uses eval or untrusted JS execution)
const math = create(all);
const rawEvaluate = math.evaluate.bind(math);
math.import(
  {
    import: () => {
      throw new Error('Function import is disabled');
    },
    createUnit: () => {
      throw new Error('Function createUnit is disabled');
    },
    evaluate: () => {
      throw new Error('Nested evaluate is disabled');
    },
    parse: () => {
      throw new Error('Nested parse is disabled');
    },
  },
  { override: true }
);

function evaluateMathExpression(expression: string): { ok: true; result: string } | { ok: false; error: string } {
  const trimmed = expression.trim();
  if (!trimmed || trimmed.length > 300) {
    return { ok: false, error: 'Expression must be between 1 and 300 characters.' };
  }

  try {
    const value = rawEvaluate(trimmed);
    if (typeof value === 'function') {
      return { ok: false, error: 'Expression must evaluate to a value, not a function.' };
    }
    const formatted =
      typeof value === 'number'
        ? Number.isFinite(value)
          ? math.format(value, { precision: 12 })
          : String(value)
        : math.format(value, { precision: 12 });
    return { ok: true, result: formatted };
  } catch (err) {
    const message = err instanceof Error ? err.message : 'Invalid math expression';
    return { ok: false, error: message };
  }
}

const calculateMathDeclaration: FunctionDeclaration = {
  name: 'calculate_math',
  description:
    'Evaluate mathematical, physics, electrical engineering, or calculus expressions accurately using code. Always call this tool for any numerical arithmetic, unit arithmetic, trigonometry, logarithms, complex numbers, or symbolic derivatives instead of guessing or calculating mentally.',
  parameters: {
    type: Type.OBJECT,
    properties: {
      expression: {
        type: Type.STRING,
        description:
          'A valid mathjs expression such as "(12 * 1000) / (1000 + 2200)", "sqrt(3^2 + 4^2)", "derivative(\'x^3 + 2*x\', \'x\')", or "sin(pi / 6)".',
      },
    },
    required: ['expression'],
  },
};

// Mauritian day key (UTC+4) so quotas reset cleanly at midnight Mauritius time
function getMauritiusDateKey(): string {
  return new Intl.DateTimeFormat('en-CA', {
    timeZone: 'Indian/Mauritius',
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
  }).format(new Date());
}

// In-memory daily quota counters keyed by `${dateKey}:${identifier}`
const userUsageMap = new Map<string, number>();
const guestUsageMap = new Map<string, number>();
const guestGlobalUsageMap = new Map<string, number>();
const ipUsageMap = new Map<string, number>();
const pdfExtractUsageMap = new Map<string, number>();

function pruneStaleUsage(currentDateKey: string): void {
  const prefix = `${currentDateKey}:`;
  for (const key of userUsageMap.keys()) {
    if (!key.startsWith(prefix)) userUsageMap.delete(key);
  }
  for (const key of guestUsageMap.keys()) {
    if (!key.startsWith(prefix)) guestUsageMap.delete(key);
  }
  for (const key of guestGlobalUsageMap.keys()) {
    if (key !== currentDateKey) guestGlobalUsageMap.delete(key);
  }
  for (const key of ipUsageMap.keys()) {
    if (!key.startsWith(prefix)) ipUsageMap.delete(key);
  }
  for (const key of pdfExtractUsageMap.keys()) {
    if (!key.startsWith(prefix)) pdfExtractUsageMap.delete(key);
  }
}

function signGuestId(id: string): string {
  const sig = crypto.createHmac('sha256', COOKIE_SECRET).update(id).digest('base64url');
  return `${id}.${sig}`;
}

function verifySignedGuestId(token: string | undefined): string | null {
  if (!token || typeof token !== 'string') return null;
  const dotIdx = token.indexOf('.');
  if (dotIdx <= 0) return null;
  const id = token.slice(0, dotIdx);
  const sig = token.slice(dotIdx + 1);
  if (!/^[a-f0-9-]{16,64}$/i.test(id)) return null;
  const expected = crypto.createHmac('sha256', COOKIE_SECRET).update(id).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length) return null;
  if (!crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  return id;
}

function parseCookies(cookieHeader: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!cookieHeader) return out;
  for (const part of cookieHeader.split(';')) {
    const eq = part.indexOf('=');
    if (eq === -1) continue;
    const key = part.slice(0, eq).trim();
    const val = part.slice(eq + 1).trim();
    if (key) out[key] = decodeURIComponent(val);
  }
  return out;
}

function getOrCreateGuestId(req: Request, res: Response): string {
  const cookies = parseCookies(req.headers.cookie);
  const existing = verifySignedGuestId(cookies[GUEST_COOKIE_NAME]);
  if (existing) return existing;

  const newId = crypto.randomUUID();
  const signed = signGuestId(newId);
  const isHttps = req.secure || req.headers['x-forwarded-proto'] === 'https';

  const parts = [
    `${GUEST_COOKIE_NAME}=${encodeURIComponent(signed)}`,
    'Path=/',
    'HttpOnly',
    'Max-Age=2592000',
  ];
  if (isHttps) {
    parts.push('Secure', 'SameSite=None', 'Partitioned');
  } else {
    parts.push('SameSite=Lax');
  }
  res.setHeader('Set-Cookie', parts.join('; '));
  return newId;
}

interface CallerContext {
  mode: 'user' | 'guest';
  id: string;
  email?: string;
}

interface CallerRequest extends Request {
  caller?: CallerContext;
}

async function resolveCaller(
  req: CallerRequest,
  res: Response,
  next: NextFunction
): Promise<void> {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice('Bearer '.length).trim();
    if (token) {
      if (!firebaseAdminApp) {
        res.status(503).json({
          error: 'Student sign-in is not configured on the server yet.',
        });
        return;
      }
      try {
        const decoded = await getAdminAuth(firebaseAdminApp).verifyIdToken(token);
        if (!decoded.uid || decoded.email_verified !== true) {
          res.status(403).json({
            error: 'Please sign in with a verified Google account.',
          });
          return;
        }
        req.caller = {
          mode: 'user',
          id: decoded.uid,
          email: typeof decoded.email === 'string' ? decoded.email.toLowerCase() : undefined,
        };
        next();
        return;
      } catch {
        res.status(401).json({
          error: 'Your sign-in session expired. Please sign in with Google again.',
        });
        return;
      }
    }
  }

  // Guest Mode caller via signed HTTP-only cookie
  const guestId = getOrCreateGuestId(req, res);
  req.caller = { mode: 'guest', id: guestId };
  next();
}

function getClientIp(req: Request): string {
  return req.ip || req.socket.remoteAddress || 'unknown';
}

function getQuotaStatus(caller: CallerContext, _ip: string) {
  const dayKey = getMauritiusDateKey();
  pruneStaleUsage(dayKey);

  if (caller.mode === 'user') {
    const used = userUsageMap.get(`${dayKey}:${caller.id}`) ?? 0;
    return {
      mode: 'user' as const,
      dayKey,
      unlimited: true,
      limit: 0,
      used,
      remaining: 999999,
      globalGuestLimitReached: false,
      ipLimited: false,
    };
  }

  const used = guestUsageMap.get(`${dayKey}:${caller.id}`) ?? 0;
  return {
    mode: 'guest' as const,
    dayKey,
    unlimited: true,
    limit: 0,
    used,
    remaining: 999999,
    globalGuestLimitReached: false,
    ipLimited: false,
  };
}

// Verify same-origin or custom header on state-changing routes
function verifySafePostRequest(req: Request, res: Response, next: NextFunction): void {
  const origin = req.headers.origin;
  const host = (req.headers['x-forwarded-host'] as string | undefined) || req.headers.host;
  const customHeader = req.headers['x-requested-with'];

  if (origin && host) {
    try {
      const originHost = new URL(origin).host;
      if (originHost !== host && customHeader !== 'StudyBuddy') {
        res.status(403).json({ error: 'Cross-origin request rejected.' });
        return;
      }
    } catch {
      res.status(403).json({ error: 'Invalid request origin.' });
      return;
    }
  } else if (customHeader !== 'StudyBuddy') {
    res.status(403).json({ error: 'Missing required request header.' });
    return;
  }
  next();
}

interface NoteInput {
  fileName: string;
  moduleName: string;
  content: string;
}

interface RepoCourseNote extends NoteInput {
  id: string;
  subjectId: SubjectId;
  sourceType: 'text';
  charCount: number;
  createdAt: string;
  updatedAt: string;
  isShared: true;
  sharedSource: 'repo';
}

const COURSE_MATERIALS_DIR = path.resolve(process.cwd(), 'course-materials');

function loadRepoCourseNotes(subjectFilter?: SubjectId): RepoCourseNote[] {
  if (!fs.existsSync(COURSE_MATERIALS_DIR)) return [];
  const subjectIds = subjectFilter ? [subjectFilter] : (Object.keys(SUBJECT_MAP) as SubjectId[]);
  const results: RepoCourseNote[] = [];

  for (const subjectId of subjectIds) {
    const subjectDir = path.resolve(COURSE_MATERIALS_DIR, subjectId);
    if (!subjectDir.startsWith(COURSE_MATERIALS_DIR + path.sep) || !fs.existsSync(subjectDir)) {
      continue;
    }

    let entries: string[] = [];
    try {
      entries = fs
        .readdirSync(subjectDir)
        .filter((name) => {
          const lower = name.toLowerCase();
          return (
            lower !== 'readme.md' &&
            (lower.endsWith('.txt') || lower.endsWith('.md'))
          );
        })
        .sort((a, b) => a.localeCompare(b, undefined, { numeric: true }))
        .slice(0, MAX_FILES_PER_SUBJECT);
    } catch {
      continue;
    }

    for (const fileName of entries) {
      const filePath = path.resolve(subjectDir, fileName);
      if (!filePath.startsWith(subjectDir + path.sep)) continue;
      try {
        const stat = fs.statSync(filePath);
        if (!stat.isFile()) continue;
        const content = fs.readFileSync(filePath, 'utf8').trim().slice(0, MAX_NOTE_CONTENT_CHARS);
        if (!content) continue;
        const iso = stat.mtime.toISOString();
        results.push({
          id: `repo:${subjectId}:${fileName}`,
          subjectId,
          moduleName: 'Pre-loaded Course Library',
          fileName: fileName.slice(0, 160),
          sourceType: 'text',
          content,
          charCount: content.length,
          createdAt: iso,
          updatedAt: iso,
          isShared: true,
          sharedSource: 'repo',
        });
      } catch {
        // Ignore unreadable file
      }
    }
  }

  return results;
}

interface PracticeTestConfig {
  questionCount: 5 | 10 | 15;
  questionStyle: 'mixed' | 'mcq' | 'theory_numerical';
  difficulty: 'warmup' | 'standard' | 'challenge';
  topicFocus: string;
  includeAnswers: boolean;
}

function sanitizePracticeTestConfig(mode: unknown, rawConfig: unknown): PracticeTestConfig | null {
  if (mode !== 'practice_test') return null;
  const obj = rawConfig && typeof rawConfig === 'object' ? (rawConfig as Record<string, unknown>) : {};
  const rawCount = Number(obj.questionCount);
  const questionCount: 5 | 10 | 15 = rawCount === 10 ? 10 : rawCount === 15 ? 15 : 5;
  const questionStyle: PracticeTestConfig['questionStyle'] =
    obj.questionStyle === 'mcq' || obj.questionStyle === 'theory_numerical'
      ? obj.questionStyle
      : 'mixed';
  const difficulty: PracticeTestConfig['difficulty'] =
    obj.difficulty === 'warmup' || obj.difficulty === 'challenge' ? obj.difficulty : 'standard';
  const topicFocus =
    typeof obj.topicFocus === 'string' ? obj.topicFocus.trim().slice(0, 160) : '';
  const includeAnswers = Boolean(obj.includeAnswers);

  return {
    questionCount,
    questionStyle,
    difficulty,
    topicFocus,
    includeAnswers,
  };
}

function mergeSubjectNotes(
  subjectId: SubjectId,
  clientNotes: NoteInput[],
  isPracticeTest = false
): NoteInput[] {
  const repoNotes =
    subjectId === 'sheldon' && isPracticeTest
      ? loadRepoCourseNotes()
      : loadRepoCourseNotes(subjectId);
  const seenNames = new Set(clientNotes.map((n) => n.fileName.toLowerCase()));
  const merged = [...clientNotes];
  for (const repoNote of repoNotes) {
    if (!seenNames.has(repoNote.fileName.toLowerCase())) {
      const moduleLabel =
        subjectId === 'sheldon' && repoNote.subjectId !== 'sheldon'
          ? `${SUBJECT_MAP[repoNote.subjectId]?.shortName ?? repoNote.subjectId} · ${repoNote.moduleName}`
          : repoNote.moduleName;
      merged.push({
        fileName: repoNote.fileName,
        moduleName: moduleLabel,
        content: repoNote.content,
      });
      seenNames.add(repoNote.fileName.toLowerCase());
    }
  }
  return merged.slice(0, 60);
}

function sanitizeNotesInput(raw: unknown): NoteInput[] {
  if (!Array.isArray(raw)) return [];
  const out: NoteInput[] = [];
  for (const item of raw.slice(0, 60)) {
    if (!item || typeof item !== 'object') continue;
    const obj = item as { fileName?: unknown; moduleName?: unknown; content?: unknown };
    const fileName = typeof obj.fileName === 'string' ? obj.fileName.trim().slice(0, 160) : '';
    const moduleName =
      typeof obj.moduleName === 'string' && obj.moduleName.trim()
        ? obj.moduleName.trim().slice(0, 100)
        : 'General';
    const content =
      typeof obj.content === 'string' ? obj.content.trim().slice(0, MAX_NOTE_CONTENT_CHARS) : '';
    if (!fileName || !content) continue;
    out.push({ fileName, moduleName, content });
  }
  return out;
}

function tokenizeQuery(text: string): Set<string> {
  const words = text.toLowerCase().match(/[a-z0-9]{3,}/g) ?? [];
  return new Set(words);
}

function extractRequestedQuestionNumbers(question: string): number[] {
  const nums = new Set<number>();
  const regex = /\b(?:q(?:uestion)?\s*#?\s*|number\s+|#)(\d{1,3})\b/gi;
  let match: RegExpExecArray | null;
  while ((match = regex.exec(question)) !== null) {
    const n = Number.parseInt(match[1], 10);
    if (Number.isFinite(n) && n > 0 && n <= 200) {
      nums.add(n);
    }
  }
  return Array.from(nums);
}

function buildGroundedNotesContext(
  notes: NoteInput[],
  question: string,
  options?: { isBroadOverride?: boolean; focusQuery?: string }
): string {
  if (notes.length === 0) return '';

  const totalChars = notes.reduce((sum, n) => sum + n.content.length, 0);
  if (totalChars <= MAX_NOTES_CONTEXT_CHARS) {
    return notes
      .map(
        (n, idx) =>
          `--- NOTE ${idx + 1} | File: "${n.fileName}" | Module: "${n.moduleName}" ---\n${n.content}`
      )
      .join('\n\n');
  }

  const focusText = options?.focusQuery?.trim() ?? '';
  const isBroadOrListQuery =
    Boolean(options?.isBroadOverride && !focusText) ||
    /\b(all|every|each|entire|whole|list|sheet|worksheet|assignment|tutorial|questions|problems|solve\s+these|answer\s+these|practice\s+test|test\s+paper|mock\s+exam)\b/i.test(
      question
    );
  const requestedNumbers = extractRequestedQuestionNumbers(question);
  const queryTerms = tokenizeQuery(focusText ? `${focusText} ${question}` : question);

  interface RankedChunk {
    noteIdx: number;
    chunkIdx: number;
    fileName: string;
    moduleName: string;
    text: string;
    score: number;
  }

  const chunksByNote: RankedChunk[][] = notes.map((note, noteIdx) => {
    const paragraphs = note.content.split(/\n{2,}/);
    const noteChunks: RankedChunk[] = [];
    let buffer = '';
    let chunkIdx = 0;

    const scoreText = (text: string, idx: number): number => {
      const lower = text.toLowerCase();
      let score = idx === 0 ? 1 : 0;
      for (const term of queryTerms) {
        if (lower.includes(term)) score += 3;
      }
      for (const num of requestedNumbers) {
        const numRegex = new RegExp(`(?:^|\\s)(?:q(?:uestion)?\\s*#?\\s*)?${num}(?:[.):\\s]|$)`, 'im');
        if (numRegex.test(text)) score += 10;
      }
      if (
        queryTerms.size > 0 &&
        note.moduleName
          .toLowerCase()
          .split(/\s+/)
          .some((w) => queryTerms.has(w))
      ) {
        score += 2;
      }
      return score;
    };

    const pushChunk = (text: string) => {
      const trimmed = text.trim();
      if (!trimmed) return;
      noteChunks.push({
        noteIdx,
        chunkIdx,
        fileName: note.fileName,
        moduleName: note.moduleName,
        text: trimmed,
        score: scoreText(trimmed, chunkIdx),
      });
      chunkIdx += 1;
    };

    for (const para of paragraphs) {
      if (buffer.length + para.length + 2 > 1400 && buffer.length > 0) {
        pushChunk(buffer);
        buffer = '';
      }
      buffer = buffer ? `${buffer}\n\n${para}` : para;
      if (buffer.length > 1400) {
        while (buffer.length > 1400) {
          pushChunk(buffer.slice(0, 1400));
          buffer = buffer.slice(1400);
        }
      }
    }
    if (buffer.trim()) {
      pushChunk(buffer);
    }
    return noteChunks;
  });

  const selected: RankedChunk[] = [];
  let usedChars = 0;

  if (isBroadOrListQuery && requestedNumbers.length === 0) {
    // Preserve sequential order from the start of each note/question sheet so items aren't dropped randomly
    const maxChunks = Math.max(...chunksByNote.map((c) => c.length), 0);
    for (let cIdx = 0; cIdx < maxChunks; cIdx += 1) {
      for (let nIdx = 0; nIdx < chunksByNote.length; nIdx += 1) {
        const chunk = chunksByNote[nIdx][cIdx];
        if (!chunk) continue;
        if (usedChars + chunk.text.length + 120 > MAX_NOTES_CONTEXT_CHARS) continue;
        selected.push(chunk);
        usedChars += chunk.text.length + 120;
      }
    }
  } else {
    const allChunks = chunksByNote.flat();
    allChunks.sort((a, b) => b.score - a.score || a.noteIdx - b.noteIdx || a.chunkIdx - b.chunkIdx);
    for (const chunk of allChunks) {
      if (usedChars + chunk.text.length + 120 > MAX_NOTES_CONTEXT_CHARS) continue;
      selected.push(chunk);
      usedChars += chunk.text.length + 120;
    }
  }

  selected.sort((a, b) => a.noteIdx - b.noteIdx || a.chunkIdx - b.chunkIdx);
  return selected
    .map(
      (c) =>
        `--- EXCERPT | File: "${c.fileName}" | Module: "${c.moduleName}" ---\n${c.text}`
    )
    .join('\n\n');
}

function buildTutorSystemInstruction(
  subjectId: SubjectId,
  notesContext: string,
  testConfig?: PracticeTestConfig | null
): string {
  const subject = SUBJECT_MAP[subjectId];
  const isGeneralTab = subjectId === 'sheldon';
  const baseLines = [
    `You are Sheldon, a calm, supportive AI study tutor on AppranVIT for undergraduate students at VIT Mauritius.`,
    isGeneralTab
      ? `The student is currently in the "Sheldon" General Questions tab (open academic questions, cross-subject doubts, study planning, or general concepts — not restricted to one course).`
      : `The student has selected the theory subject: "${subject.name}" (${subject.focus}).`,
    isGeneralTab
      ? `Helpful areas here: ${subject.topics.join('; ')}.`
      : `Key theory topics for this course: ${subject.topics.join('; ')}.`,
    ``,
    `TEACHING STYLE RULES:`,
    `1. Explain step by step in simple, plain, beginner-friendly language. Format answers cleanly like ChatGPT with generous vertical spacing — NEVER output dense walls of text.`,
    `2. Always put a blank line between headings, short paragraphs, numbered steps, sub-parts like (a), (b), (c), and standalone equations. Use clear Markdown headings (### ...) or bold step labels on their own lines (**Step 1: ...**), and use \`---\` horizontal dividers between major sections or separate questions.`,
    `3. Use clean Markdown. Put short inline math inside $...$ and important formulas or multi-part equations on their own line inside $$...$$ with blank lines above and below. For Python, use fenced \`\`\`python code blocks.`,
    isGeneralTab
      ? `4. Answer any general academic, cross-subject, or study-skills question clearly and directly while keeping explanations accurate and beginner-friendly.`
      : `4. Focus only on theory concepts and problem solving (no lab experiments or lab-manual assumptions unless the student specifically asks a conceptual question).`,
    testConfig
      ? `5. Follow the PRACTICE TEST PAPER GENERATION RULES below rather than the standard single-check-question ending.`
      : `5. At the end of EVERY response, add a \`---\` divider and ask exactly ONE short, targeted question to check the student's understanding under a clear heading "**Check your understanding:**". Wait for their reply rather than giving away the answer to that check question.`,
    ``,
    `MULTI-QUESTION LISTS & QUESTION SHEETS (CRITICAL):`,
    `1. When the student provides a list of multiple questions (pasted in chat or inside UPLOADED COURSE NOTES) and asks to answer/solve them (e.g. "answer these", "solve all", "help with the worksheet", or specific question numbers like Q1–Q5), NEVER pick just one random question.`,
    `2. Answer EVERY requested question in strict sequential/numerical order (use headings like "**Question 1:**", "**Question 2:**", etc.), briefly restating each question first so the student can verify nothing was skipped.`,
    `3. Keep each solution clear, concise, and step-by-step so all questions fit cleanly in one response. Still call \`calculate_math\` for every numerical calculation across all questions.`,
    `4. Only if a sheet contains too many long problems to fit comfortably in one reply (more than ~8 multi-step questions), solve Questions 1 through 8 completely in numerical order and explicitly state at the end which question numbers remain (e.g., "Reply 'continue' for Questions 9–12").`,
    `5. Place the single "**Check your understanding:**" prompt ONCE at the very end after all answered questions — never after each individual question.`,
    ``,
    `ACCURACY & HONESTY RULES:`,
    `1. NEVER invent facts, formulas, physical constants, theorem names, or textbook references. If you are not sure about something, or if the student's problem is missing needed numbers or context, say clearly that you are unsure or state what is missing.`,
    `2. NEVER guess or do mental math for numerical problems, algebraic checks, or derivatives. Always call the \`calculate_math\` tool to compute exact numbers with code, then use those exact numbers in your explanation.`,
    ``,
    `PRIVACY RULES:`,
    `1. Users are 18 or older. Never ask for names, emails, student IDs, phone numbers, or any personal information.`,
  ];

  if (testConfig) {
    const styleLabel =
      testConfig.questionStyle === 'mcq'
        ? 'Multiple Choice Questions (4 options A, B, C, D per question, worth 1 or 2 marks each)'
        : testConfig.questionStyle === 'theory_numerical'
          ? 'Theory explanations, short derivations, code tracing (if Python), and numerical problems (2 to 5 marks each — NO MCQs)'
          : 'Exam Mix: start with quick conceptual/MCQ items (1–2 marks each), then medium short-answer/conceptual questions (3 marks), and finish with longer numerical/derivation/code problems (4–5 marks)';

    const difficultyLabel =
      testConfig.difficulty === 'warmup'
        ? 'Warm-up (introductory foundational concepts and straightforward one-step calculations)'
        : testConfig.difficulty === 'challenge'
          ? 'Challenge (multi-step exam-hard problems, edge cases, and deeper derivations)'
          : 'Standard Exam (realistic VIT Mauritius mid-term / final exam level)';

    baseLines.push(
      ``,
      `PRACTICE TEST PAPER GENERATION RULES (CRITICAL — FOLLOW STRICTLY):`,
      `The student clicked "Generate Practice Test Paper" in ${subject.name}. Create a structured, printable-ready exam practice paper.`,
      `- Exact number of questions: ${testConfig.questionCount} questions (numbered **Question 1** through **Question ${testConfig.questionCount}** — do NOT output fewer or more).`,
      `- Question style: ${styleLabel}.`,
      `- Difficulty level: ${difficultyLabel}.`,
      testConfig.topicFocus
        ? `- Topic focus requested by the student: "${testConfig.topicFocus}". Prioritize questions from this topic/module in the loaded notes first.`
        : `- Topic coverage: Draw evenly across the loaded course materials so the student practices breadth across modules.`,
      `- Header format: Start with a clean Markdown header \`## Practice Test Paper — ${subject.shortName}\`, list the difficulty, question count, and **Total Marks** (exact sum of all question marks), plus a concise 1-line instruction.`,
      `- Per-question format: Use \`**Question N** [X marks]\`, give clear given values/units/code snippets, and keep formatting crisp.`,
      `- Math verification: Call \`calculate_math\` BEFORE finalizing any numerical problem or MCQ numeric distractors so every calculated value and option is 100% mathematically verified.`,
      notesContext
        ? `- Grounding: Base every question on the concepts, formulas, definitions, and problem patterns in the COURSE NOTES & MATERIALS below, and cite the source file inline or at the bottom of the paper using [Source: <fileName> · <moduleName>] (do NOT invent file names).`
        : `- No library files are loaded for this tab right now: state briefly upfront in 1 short sentence that no pre-loaded library notes were found for this subject yet, so this practice test uses standard VIT Mauritius syllabus topics.`,
      testConfig.includeAnswers
        ? `- Answer key requested: Place ALL ${testConfig.questionCount} questions cleanly first under \`### Questions\`, then add a horizontal divider \`---\` and \`### Answer Key & Worked Solutions\` at the bottom with step-by-step solutions and final answers for every question.`
        : `- Practice mode (HIDE ANSWERS): Do NOT reveal any answers, correct MCQ letters, hints that give away the answer, or worked solutions! End with a short prompt: "**Ready to check?** Reply with your answers (e.g. \`1: B, 2: ...\` or paste your working) and I will grade your paper step by step."`
    );
  }

  if (notesContext) {
    baseLines.push(
      ``,
      `COURSE NOTES GROUNDING RULES (CRITICAL — FOLLOW STRICTLY):`,
      `Course notes and materials are loaded below for ${subject.name}.`,
      `1. Search and base your answer on the COURSE NOTES below FIRST. If the notes contain a list of questions/problems and the student asks you to answer them, answer ALL of them in numerical order.`,
      `2. Whenever you use an explanation, definition, formula, question, or example from a note, cite the exact file name and module inline like [Source: <fileName> · <moduleName>].`,
      `3. If the answer (or part of it) is NOT in the provided course notes, say so clearly upfront ("This is not covered in your course notes.") and label any general explanation under the exact heading "**Not from course notes:**". (Note: if the questions themselves come from a course sheet and only the worked solutions use standard course methods not written in the sheet, cite the sheet for each question and clearly mark worked solutions not written in the notes under "**Not from course notes:**" or explain clearly which file the questions came from.)`,
      `4. Never invent file names or claim something is in the notes if it is not actually written in the excerpts below.`,
      ``,
      `COURSE NOTES & MATERIALS:`,
      notesContext
    );
  }

  return baseLines.join('\n');
}

// Persistent server-side store for "Report wrong answer" submissions
const DATA_DIR = path.resolve(process.cwd(), 'data');
const REPORTS_FILE = path.resolve(DATA_DIR, 'reports.json');

interface WrongAnswerReport {
  id: string;
  createdAt: string;
  subjectId: SubjectId;
  messageId: string;
  reason: string;
  details: string;
  messageExcerpt: string;
}

const ALLOWED_REPORT_REASONS = new Set([
  'Wrong formula or concept',
  'Calculation error',
  'Unclear explanation',
  'Check question issue',
  'Other',
]);

function saveReport(report: WrongAnswerReport): void {
  if (!fs.existsSync(DATA_DIR)) {
    fs.mkdirSync(DATA_DIR, { recursive: true });
  }
  if (!REPORTS_FILE.startsWith(DATA_DIR + path.sep)) {
    throw new Error('Invalid report path');
  }

  let existing: WrongAnswerReport[] = [];
  if (fs.existsSync(REPORTS_FILE)) {
    try {
      const raw = fs.readFileSync(REPORTS_FILE, 'utf8');
      const parsed = JSON.parse(raw);
      if (Array.isArray(parsed)) {
        existing = parsed;
      }
    } catch {
      existing = [];
    }
  }
  existing.push(report);
  // Keep file bounded to latest 1000 reports
  if (existing.length > 1000) {
    existing = existing.slice(-1000);
  }
  fs.writeFileSync(REPORTS_FILE, JSON.stringify(existing, null, 2), 'utf8');
}

function getGeminiClient(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

function getGeminiErrInfo(e: unknown) {
  const status =
    typeof e === 'object' && e !== null && 'status' in e
      ? Number((e as { status?: unknown }).status)
      : undefined;
  const msg = e instanceof Error ? e.message : String(e);
  const isRateLimit =
    status === 429 ||
    msg.includes('RESOURCE_EXHAUSTED') ||
    msg.toLowerCase().includes('rate limit') ||
    msg.toLowerCase().includes('quota');
  const isUnavailable =
    status === 503 || msg.includes('UNAVAILABLE') || msg.includes('high demand');
  return { status, msg, isRateLimit, isUnavailable, isRetryable: isRateLimit || isUnavailable };
}

function mapGeminiPublicError(err: unknown): { status: number; message: string } {
  const { status: errStatus, msg: errMsg } = getGeminiErrInfo(err);
  if (
    errStatus === 403 ||
    errMsg.includes('PERMISSION_DENIED') ||
    errMsg.includes('API_KEY_INVALID') ||
    errMsg.includes('API key')
  ) {
    return {
      status: 503,
      message: 'The server Gemini API key appears missing or invalid. Please check it in Settings > Secrets.',
    };
  }
  if (errStatus === 503 || errMsg.includes('UNAVAILABLE') || errMsg.includes('high demand')) {
    return {
      status: 503,
      message: 'Sheldon is experiencing high demand right now. Please wait a few seconds and try again.',
    };
  }
  if (errStatus === 429 || errMsg.includes('RESOURCE_EXHAUSTED')) {
    return {
      status: 429,
      message:
        'The Gemini API rate limit or free-tier quota was reached. Please wait 15–30 seconds and try again, or check your Gemini API key quota in Settings > Secrets.',
    };
  }
  if (errStatus === 404 || errMsg.includes('NOT_FOUND')) {
    return {
      status: 502,
      message: 'The configured tutor model was not found. Please contact the app maintainer.',
    };
  }
  return {
    status: 502,
    message: 'Something went wrong while reaching Sheldon. Please try again.',
  };
}

type TutorModel = 'gemini-3.1-flash-lite' | 'gemini-4-hydrogen';
type TutorModelPreset =
  | 'gemini-3.1-flash-lite'
  | 'gemini-4-hydrogen'
  | 'gemini-4-hydrogen-deep';

interface TutorModelRef {
  current: TutorModel;
  thinkingLevel?: ThinkingLevel;
}

const ALLOWED_TUTOR_PRESETS = new Set<string>([
  'gemini-3.1-flash-lite',
  'gemini-4-hydrogen',
  'gemini-4-hydrogen-deep',
]);

function resolveTutorModelSelection(rawModel: unknown): {
  preset: TutorModelPreset;
  modelRef: TutorModelRef;
} {
  if (typeof rawModel === 'string' && ALLOWED_TUTOR_PRESETS.has(rawModel)) {
    if (rawModel === 'gemini-4-hydrogen-deep') {
      return {
        preset: 'gemini-4-hydrogen-deep',
        modelRef: {
          current: 'gemini-4-hydrogen',
          thinkingLevel: ThinkingLevel.HIGH,
        },
      };
    }
    if (rawModel === 'gemini-4-hydrogen') {
      return {
        preset: 'gemini-4-hydrogen',
        modelRef: {
          current: 'gemini-4-hydrogen',
          thinkingLevel: ThinkingLevel.LOW,
        },
      };
    }
  }
  return {
    preset: 'gemini-3.1-flash-lite',
    modelRef: {
      current: 'gemini-3.1-flash-lite',
    },
  };
}

function resolveActualTutorPreset(
  requestedPreset: TutorModelPreset,
  modelRef: TutorModelRef
): TutorModelPreset {
  if (modelRef.current === 'gemini-3.1-flash-lite') {
    return 'gemini-3.1-flash-lite';
  }
  return requestedPreset === 'gemini-4-hydrogen-deep'
    ? 'gemini-4-hydrogen-deep'
    : 'gemini-4-hydrogen';
}

function getAlternateTutorModel(model: TutorModel): TutorModel {
  return model === 'gemini-3.1-flash-lite' ? 'gemini-4-hydrogen' : 'gemini-3.1-flash-lite';
}

async function generateWithRetryAndFallback(
  ai: GoogleGenAI,
  params: Omit<GenerateContentParameters, 'model'>,
  modelRef: TutorModelRef
): Promise<GenerateContentResponse> {
  const callModel = (model: TutorModel) =>
    ai.models.generateContent({
      ...params,
      model,
      config:
        model === 'gemini-4-hydrogen'
          ? {
              ...params.config,
              thinkingConfig: { thinkingLevel: modelRef.thinkingLevel ?? ThinkingLevel.LOW },
            }
          : params.config,
    });

  const initialModel = modelRef.current;
  try {
    return await callModel(modelRef.current);
  } catch (firstErr) {
    const info = getGeminiErrInfo(firstErr);
    if (!info.isRetryable) {
      throw firstErr;
    }

    if (info.isRateLimit) {
      modelRef.current = getAlternateTutorModel(modelRef.current);
      await new Promise((r) => setTimeout(r, 350));
      try {
        return await callModel(modelRef.current);
      } catch (fallbackErr) {
        const fallbackInfo = getGeminiErrInfo(fallbackErr);
        if (!fallbackInfo.isRetryable) {
          throw fallbackErr;
        }
        await new Promise((r) => setTimeout(r, 1000));
        return await callModel(modelRef.current);
      }
    }

    await new Promise((r) => setTimeout(r, 500));
    try {
      return await callModel(modelRef.current);
    } catch (secondErr) {
      const secondInfo = getGeminiErrInfo(secondErr);
      if (!secondInfo.isRetryable || modelRef.current !== initialModel) {
        throw secondErr;
      }
      modelRef.current = getAlternateTutorModel(modelRef.current);
      return await callModel(modelRef.current);
    }
  }
}

async function generateStreamWithRetryAndFallback(
  ai: GoogleGenAI,
  params: Omit<GenerateContentParameters, 'model'>,
  modelRef: TutorModelRef
): Promise<AsyncGenerator<GenerateContentResponse>> {
  const callStream = (model: TutorModel) =>
    ai.models.generateContentStream({
      ...params,
      model,
      config:
        model === 'gemini-4-hydrogen'
          ? {
              ...params.config,
              thinkingConfig: { thinkingLevel: modelRef.thinkingLevel ?? ThinkingLevel.LOW },
            }
          : params.config,
    });

  const initialModel = modelRef.current;
  try {
    return await callStream(modelRef.current);
  } catch (firstErr) {
    const info = getGeminiErrInfo(firstErr);
    if (!info.isRetryable) {
      throw firstErr;
    }

    if (info.isRateLimit) {
      modelRef.current = getAlternateTutorModel(modelRef.current);
      await new Promise((r) => setTimeout(r, 350));
      try {
        return await callStream(modelRef.current);
      } catch (fallbackErr) {
        const fallbackInfo = getGeminiErrInfo(fallbackErr);
        if (!fallbackInfo.isRetryable) {
          throw fallbackErr;
        }
        await new Promise((r) => setTimeout(r, 1000));
        return await callStream(modelRef.current);
      }
    }

    await new Promise((r) => setTimeout(r, 500));
    try {
      return await callStream(modelRef.current);
    } catch (secondErr) {
      const secondInfo = getGeminiErrInfo(secondErr);
      if (!secondInfo.isRetryable || modelRef.current !== initialModel) {
        throw secondErr;
      }
      modelRef.current = getAlternateTutorModel(modelRef.current);
      return await callStream(modelRef.current);
    }
  }
}

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use('/api/notes/extract-pdf', express.json({ limit: '8mb' }));
  app.use('/api/tutor/chat', express.json({ limit: '6mb' }));
  app.use(express.json({ limit: '64kb' }));

  // Public pre-loaded repository course library notes (disk files under course-materials/)
  app.get('/api/course-library', (_req: Request, res: Response) => {
    res.json({ notes: loadRepoCourseNotes() });
  });

  // Daily activity & access status endpoint (signed-in student or guest)
  app.get('/api/quota', resolveCaller, (req: CallerRequest, res: Response) => {
    const caller = req.caller!;
    const quota = getQuotaStatus(caller, getClientIp(req));
    res.json({
      mode: quota.mode,
      unlimited: quota.unlimited,
      limit: quota.limit,
      used: quota.used,
      remaining: quota.remaining,
      globalGuestLimitReached: quota.globalGuestLimitReached,
      dayKey: quota.dayKey,
    });
  });

  // PDF text extraction endpoint for uploading course notes
  app.post('/api/notes/extract-pdf', verifySafePostRequest, resolveCaller, async (req: CallerRequest, res: Response) => {
    const caller = req.caller!;
    const dayKey = getMauritiusDateKey();
    pruneStaleUsage(dayKey);
    const extractKey = `${dayKey}:${caller.mode}:${caller.id}`;
    const usedCount = pdfExtractUsageMap.get(extractKey) ?? 0;
    const pdfExtractLimit =
      caller.mode === 'user' && caller.email === ADMIN_EMAIL
        ? ADMIN_DAILY_PDF_EXTRACT_LIMIT
        : DAILY_PDF_EXTRACT_LIMIT;
    if (usedCount >= pdfExtractLimit) {
      res.status(429).json({
        error: `Daily PDF upload limit reached (${pdfExtractLimit} PDFs per day). You can still paste text notes anytime.`,
      });
      return;
    }

    const body = req.body as { fileName?: unknown; pdfBase64?: unknown };
    const fileName = typeof body?.fileName === 'string' ? body.fileName.trim().slice(0, 160) : '';
    const rawBase64 = typeof body?.pdfBase64 === 'string' ? body.pdfBase64.trim() : '';

    if (!fileName || !rawBase64) {
      res.status(400).json({ error: 'Please select a PDF file to extract.' });
      return;
    }

    const cleanBase64 = rawBase64.replace(/^data:application\/pdf;base64,/, '').replace(/\s+/g, '');
    if (!/^[A-Za-z0-9+/=]+$/.test(cleanBase64)) {
      res.status(400).json({ error: 'Invalid PDF file encoding.' });
      return;
    }

    const pdfBytes = Buffer.from(cleanBase64, 'base64');
    if (pdfBytes.length < 10 || pdfBytes.length > MAX_PDF_BYTES) {
      res.status(400).json({ error: 'PDF file must be under 5 MB.' });
      return;
    }
    if (!pdfBytes.subarray(0, 5).equals(Buffer.from('%PDF-'))) {
      res.status(400).json({ error: 'That file does not look like a valid PDF.' });
      return;
    }

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error: 'Gemini API key is not configured on the server yet. Please add GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    pdfExtractUsageMap.set(extractKey, usedCount + 1);
    const modelRef: { current: TutorModel } = {
      current: 'gemini-4-hydrogen',
    };

    try {
      const response = await generateWithRetryAndFallback(
        ai,
        {
          contents: {
            parts: [
              {
                inlineData: {
                  mimeType: 'application/pdf',
                  data: cleanBase64,
                },
              },
              {
                text: [
                  `Extract all readable study notes, headings, definitions, theorems, equations, code examples, bullet points, AND every numbered/lettered question or sub-question (including multiple-choice options and given values) from this PDF ("${fileName}").`,
                  `Preserve ALL numbered or lettered questions and sub-questions verbatim in exact numerical order from start to finish — do NOT skip, merge, or summarize any question.`,
                  `Format cleanly in Markdown (use $...$ or $$...$$ for math equations and fenced code blocks for code).`,
                  `ONLY include content that actually appears in the PDF. Do NOT add outside explanations, answers, or invented content.`,
                  `If the PDF has no readable text, reply with NO_READABLE_TEXT.`,
                ].join('\n'),
              },
            ],
          },
        },
        modelRef
      );

      const extracted = (response.text ?? '').trim();
      if (!extracted || extracted === 'NO_READABLE_TEXT') {
        throw new Error('Could not find readable text inside that PDF.');
      }

      const truncated = extracted.length > MAX_NOTE_CONTENT_CHARS;
      const safeText = extracted.slice(0, MAX_NOTE_CONTENT_CHARS);

      res.json({
        extractedText: safeText,
        truncated,
      });
    } catch (err) {
      pdfExtractUsageMap.set(extractKey, usedCount);
      const errStatus =
        typeof err === 'object' && err !== null && 'status' in err
          ? Number((err as { status?: unknown }).status)
          : undefined;
      const errMsg = err instanceof Error ? err.message : 'Unable to read PDF right now.';
      console.error('PDF extract error:', errStatus, errMsg);

      if (errMsg.includes('readable text')) {
        res.status(422).json({ error: 'Could not find readable text inside that PDF. Try pasting the text instead.' });
        return;
      }
      if (errStatus === 429 || errMsg.includes('RESOURCE_EXHAUSTED')) {
        res.status(429).json({
          error:
            'The Gemini API rate limit or free-tier quota was reached. Wait 15–30 seconds and try again, or paste your text notes directly.',
        });
        return;
      }
      res.status(502).json({ error: 'Could not extract text from this PDF right now. Please try again.' });
    }
  });

  // Tutor chat endpoint (signed-in student or guest, unlimited questions)
  app.post('/api/tutor/chat', verifySafePostRequest, resolveCaller, async (req: CallerRequest, res: Response) => {
    const caller = req.caller!;
    const ip = getClientIp(req);
    const quota = getQuotaStatus(caller, ip);

    const body = req.body as {
      subjectId?: unknown;
      message?: unknown;
      history?: unknown;
      notes?: unknown;
      mode?: unknown;
      testConfig?: unknown;
      model?: unknown;
    };

    if (typeof body?.subjectId !== 'string' || !(body.subjectId in SUBJECT_MAP)) {
      res.status(400).json({ error: 'Please pick one of the four Semester 1 subjects first.' });
      return;
    }
    const subjectId = body.subjectId as SubjectId;

    if (typeof body?.message !== 'string' || !body.message.trim()) {
      res.status(400).json({ error: 'Please enter a question or reply.' });
      return;
    }
    const userMessage = body.message.trim();
    if (userMessage.length > 6000) {
      res.status(400).json({ error: 'Message is too long (maximum 6,000 characters).' });
      return;
    }

    const testConfig = sanitizePracticeTestConfig(body.mode, body.testConfig);

    // Validate sanitized chat history
    const contents: Content[] = [];
    if (Array.isArray(body.history)) {
      const recentHistory = body.history.slice(-16);
      for (const item of recentHistory) {
        if (!item || typeof item !== 'object') continue;
        const entry = item as { role?: unknown; text?: unknown };
        if ((entry.role === 'user' || entry.role === 'assistant') && typeof entry.text === 'string') {
          const text = entry.text.trim().slice(0, 6000);
          if (text) {
            contents.push({
              role: entry.role === 'user' ? 'user' : 'model',
              parts: [{ text }],
            });
          }
        }
      }
    }
    contents.push({
      role: 'user',
      parts: [{ text: userMessage }],
    });

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error: 'Gemini API key is not configured on the server yet. Please add GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    const uploadedNotes = mergeSubjectNotes(
      subjectId,
      sanitizeNotesInput(body.notes),
      Boolean(testConfig)
    );
    const notesContext = buildGroundedNotesContext(uploadedNotes, userMessage, {
      isBroadOverride: Boolean(testConfig),
      focusQuery: testConfig?.topicFocus,
    });

    // Reserve 1 quota unit before calling upstream API
    const ipKey = `${quota.dayKey}:${caller.mode}:${ip}`;
    const currentIpUsed = ipUsageMap.get(ipKey) ?? 0;
    const currentGlobalGuestUsed = guestGlobalUsageMap.get(quota.dayKey) ?? 0;

    if (caller.mode === 'user') {
      userUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used + 1);
    } else {
      guestUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used + 1);
      guestGlobalUsageMap.set(quota.dayKey, currentGlobalGuestUsed + 1);
    }
    ipUsageMap.set(ipKey, currentIpUsed + 1);

    try {
      const systemInstruction = buildTutorSystemInstruction(subjectId, notesContext, testConfig);
      const calculations: Array<{ expression: string; result: string }> = [];
      const conversation: Content[] = [...contents];
      const { preset: requestedPreset, modelRef } = resolveTutorModelSelection(body.model);

      let finalText = '';
      let lastFinishReason = '';
      for (let round = 0; round < 4; round += 1) {
        const isLastRound = round === 3;
        const response = await generateWithRetryAndFallback(
          ai,
          {
            contents: conversation,
            config: {
              systemInstruction,
              // On the final round, omit tools so the model must produce the text explanation
              ...(isLastRound ? {} : { tools: [{ functionDeclarations: [calculateMathDeclaration] }] }),
            },
          },
          modelRef
        );

        const candidate = response.candidates?.[0];
        lastFinishReason = candidate?.finishReason ? String(candidate.finishReason) : '';
        const candidateContent = candidate?.content;
        const calls = response.functionCalls;

        if (!isLastRound && calls && calls.length > 0 && candidateContent) {
          conversation.push(candidateContent);
          const responseParts = calls.map((call) => {
            if (call.name === 'calculate_math') {
              const args = call.args as { expression?: unknown } | undefined;
              const expr = typeof args?.expression === 'string' ? args.expression : '';
              const evalOutcome = evaluateMathExpression(expr);
              if (evalOutcome.ok) {
                calculations.push({ expression: expr, result: evalOutcome.result });
                return {
                  functionResponse: {
                    id: call.id,
                    name: call.name,
                    response: { expression: expr, result: evalOutcome.result },
                  },
                };
              }
              return {
                functionResponse: {
                  id: call.id,
                  name: call.name,
                  response: { expression: expr, error: evalOutcome.error },
                },
              };
            }
            return {
              functionResponse: {
                id: call.id,
                name: call.name ?? 'unknown',
                response: { error: 'Unsupported tool call' },
              },
            };
          });

          conversation.push({
            role: 'user',
            parts: responseParts,
          });
          continue;
        }

        const directText = (response.text ?? '').trim();
        const partsText = (candidateContent?.parts ?? [])
          .map((p) => (typeof p.text === 'string' ? p.text : ''))
          .join('')
          .trim();
        finalText = directText || partsText;
        break;
      }

      if (!finalText) {
        throw new Error(
          `Empty response received from tutor model (finishReason: ${lastFinishReason || 'unknown'}).`
        );
      }

      const lowerReply = finalText.toLowerCase();
      const matchedSources = uploadedNotes
        .filter((n) => lowerReply.includes(n.fileName.toLowerCase()))
        .slice(0, 6)
        .map((n) => ({ fileName: n.fileName, moduleName: n.moduleName }));
      const notFromNotes =
        uploadedNotes.length > 0 &&
        /not from course notes|not covered in your uploaded course notes/i.test(finalText);

      const updatedQuota = getQuotaStatus(caller, ip);
      res.json({
        reply: finalText,
        calculations,
        sources: matchedSources,
        notFromNotes,
        modelUsed: resolveActualTutorPreset(requestedPreset, modelRef),
        quota: {
          mode: updatedQuota.mode,
          unlimited: updatedQuota.unlimited,
          limit: updatedQuota.limit,
          used: updatedQuota.used,
          remaining: updatedQuota.remaining,
          globalGuestLimitReached: updatedQuota.globalGuestLimitReached,
          dayKey: updatedQuota.dayKey,
        },
      });
    } catch (err) {
      // Roll back quota count on server/upstream failure so failed tries don't penalize user
      if (caller.mode === 'user') {
        userUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used);
      } else {
        guestUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used);
        guestGlobalUsageMap.set(quota.dayKey, currentGlobalGuestUsed);
      }
      ipUsageMap.set(ipKey, currentIpUsed);

      const errStatus =
        typeof err === 'object' && err !== null && 'status' in err
          ? Number((err as { status?: unknown }).status)
          : undefined;
      const errMsg = err instanceof Error ? err.message : 'Unable to reach tutor right now.';
      console.error('Tutor chat error:', errStatus, errMsg);

      if (
        errStatus === 403 ||
        errMsg.includes('PERMISSION_DENIED') ||
        errMsg.includes('API_KEY_INVALID') ||
        errMsg.includes('API key')
      ) {
        res.status(503).json({
          error: 'The server Gemini API key appears missing or invalid. Please check it in Settings > Secrets.',
        });
        return;
      }
      if (errStatus === 503 || errMsg.includes('UNAVAILABLE') || errMsg.includes('high demand')) {
        res.status(503).json({
          error: 'Sheldon is experiencing high demand right now. Please wait a few seconds and try again.',
        });
        return;
      }
      if (errStatus === 429 || errMsg.includes('RESOURCE_EXHAUSTED')) {
        res.status(429).json({
          error:
            'The Gemini API rate limit or free-tier quota was reached. Please wait 15–30 seconds and try again, or check your Gemini API key quota in Settings > Secrets.',
        });
        return;
      }
      if (errStatus === 404 || errMsg.includes('NOT_FOUND')) {
        res.status(502).json({
          error: 'The configured tutor model was not found. Please contact the app maintainer.',
        });
        return;
      }

      res.status(502).json({
        error: 'Something went wrong while reaching Sheldon. Please try again.',
      });
    }
  });

  // Streaming SSE tutor chat endpoint (signed-in student or guest, unlimited questions)
  app.post('/api/tutor/chat/stream', verifySafePostRequest, resolveCaller, async (req: CallerRequest, res: Response) => {
    const caller = req.caller!;
    const ip = getClientIp(req);
    const quota = getQuotaStatus(caller, ip);

    const body = req.body as {
      subjectId?: unknown;
      message?: unknown;
      history?: unknown;
      notes?: unknown;
      mode?: unknown;
      testConfig?: unknown;
      model?: unknown;
    };

    if (typeof body?.subjectId !== 'string' || !(body.subjectId in SUBJECT_MAP)) {
      res.status(400).json({ error: 'Please pick a subject or Sheldon tab first.' });
      return;
    }
    const subjectId = body.subjectId as SubjectId;

    if (typeof body?.message !== 'string' || !body.message.trim()) {
      res.status(400).json({ error: 'Please enter a question or reply.' });
      return;
    }
    const userMessage = body.message.trim();
    if (userMessage.length > 6000) {
      res.status(400).json({ error: 'Message is too long (maximum 6,000 characters).' });
      return;
    }

    const testConfig = sanitizePracticeTestConfig(body.mode, body.testConfig);

    const contents: Content[] = [];
    if (Array.isArray(body.history)) {
      const recentHistory = body.history.slice(-16);
      for (const item of recentHistory) {
        if (!item || typeof item !== 'object') continue;
        const entry = item as { role?: unknown; text?: unknown };
        if ((entry.role === 'user' || entry.role === 'assistant') && typeof entry.text === 'string') {
          const text = entry.text.trim().slice(0, 6000);
          if (text) {
            contents.push({
              role: entry.role === 'user' ? 'user' : 'model',
              parts: [{ text }],
            });
          }
        }
      }
    }
    contents.push({
      role: 'user',
      parts: [{ text: userMessage }],
    });

    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error: 'Gemini API key is not configured on the server yet. Please add GEMINI_API_KEY in Settings > Secrets.',
      });
      return;
    }

    const uploadedNotes = mergeSubjectNotes(
      subjectId,
      sanitizeNotesInput(body.notes),
      Boolean(testConfig)
    );
    const notesContext = buildGroundedNotesContext(uploadedNotes, userMessage, {
      isBroadOverride: Boolean(testConfig),
      focusQuery: testConfig?.topicFocus,
    });

    // Reserve 1 quota unit before opening stream
    const ipKey = `${quota.dayKey}:${caller.mode}:${ip}`;
    const currentIpUsed = ipUsageMap.get(ipKey) ?? 0;
    const currentGlobalGuestUsed = guestGlobalUsageMap.get(quota.dayKey) ?? 0;

    if (caller.mode === 'user') {
      userUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used + 1);
    } else {
      guestUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used + 1);
      guestGlobalUsageMap.set(quota.dayKey, currentGlobalGuestUsed + 1);
    }
    ipUsageMap.set(ipKey, currentIpUsed + 1);

    res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
    res.setHeader('Cache-Control', 'no-cache, no-transform');
    res.setHeader('Connection', 'keep-alive');
    res.setHeader('X-Accel-Buffering', 'no');
    res.flushHeaders?.();

    let clientClosed = false;
    res.on('close', () => {
      if (!res.writableEnded) {
        clientClosed = true;
      }
    });

    const sendSse = (event: string, data: unknown) => {
      if (clientClosed || res.writableEnded) return;
      res.write(`event: ${event}\ndata: ${JSON.stringify(data)}\n\n`);
    };

    sendSse('status', {
      text: testConfig ? 'Sheldon is building your practice test paper...' : 'Sheldon is thinking...',
    });

    try {
      const systemInstruction = buildTutorSystemInstruction(subjectId, notesContext, testConfig);
      const calculations: Array<{ expression: string; result: string }> = [];
      const conversation: Content[] = [...contents];
      const { preset: requestedPreset, modelRef } = resolveTutorModelSelection(body.model);

      let finalText = '';
      let lastFinishReason = '';

      for (let round = 0; round < 4; round += 1) {
        if (clientClosed) break;
        const isLastRound = round === 3;
        const requestParams: Omit<GenerateContentParameters, 'model'> = {
          contents: conversation,
          config: {
            systemInstruction,
            ...(isLastRound ? {} : { tools: [{ functionDeclarations: [calculateMathDeclaration] }] }),
          },
        };

        let roundText = '';
        let roundParts: NonNullable<NonNullable<GenerateContentResponse['candidates']>[number]['content']>['parts'] = [];
        let roundCalls: NonNullable<GenerateContentResponse['functionCalls']> = [];

        const stream = await generateStreamWithRetryAndFallback(ai, requestParams, modelRef);
        if (clientClosed) break;

        try {
          for await (const chunk of stream) {
            if (clientClosed) break;
            const candidate = chunk.candidates?.[0];
            if (candidate?.finishReason) {
              lastFinishReason = String(candidate.finishReason);
            }
            const chunkParts = candidate?.content?.parts ?? [];
            if (chunkParts.length > 0) {
              roundParts = [...(roundParts ?? []), ...chunkParts];
            }
            const calls = chunk.functionCalls ?? [];
            if (calls.length > 0) {
              roundCalls = [...roundCalls, ...calls];
            }

            const deltaText = chunk.text ?? '';
            if (deltaText && roundCalls.length === 0) {
              roundText += deltaText;
              sendSse('delta', { text: deltaText });
            }
          }
        } catch (streamErr) {
          const info = getGeminiErrInfo(streamErr);
          if (
            roundText.length === 0 &&
            roundCalls.length === 0 &&
            info.isRetryable
          ) {
            modelRef.current = getAlternateTutorModel(modelRef.current);
            const fallbackStream = await generateStreamWithRetryAndFallback(ai, requestParams, modelRef);
            for await (const chunk of fallbackStream) {
              if (clientClosed) break;
              const candidate = chunk.candidates?.[0];
              if (candidate?.finishReason) {
                lastFinishReason = String(candidate.finishReason);
              }
              const chunkParts = candidate?.content?.parts ?? [];
              if (chunkParts.length > 0) {
                roundParts = [...(roundParts ?? []), ...chunkParts];
              }
              const calls = chunk.functionCalls ?? [];
              if (calls.length > 0) {
                roundCalls = [...roundCalls, ...calls];
              }
              const deltaText = chunk.text ?? '';
              if (deltaText && roundCalls.length === 0) {
                roundText += deltaText;
                sendSse('delta', { text: deltaText });
              }
            }
          } else {
            throw streamErr;
          }
        }

        if (clientClosed) break;

        if (!isLastRound && roundCalls.length > 0 && (roundParts?.length ?? 0) > 0) {
          sendSse('status', { text: 'Sheldon is checking numbers with code...' });
          conversation.push({
            role: 'model',
            parts: roundParts,
          });
          const responseParts = roundCalls.map((call) => {
            if (call.name === 'calculate_math') {
              const args = call.args as { expression?: unknown } | undefined;
              const expr = typeof args?.expression === 'string' ? args.expression : '';
              const evalOutcome = evaluateMathExpression(expr);
              if (evalOutcome.ok) {
                calculations.push({ expression: expr, result: evalOutcome.result });
                return {
                  functionResponse: {
                    id: call.id,
                    name: call.name,
                    response: { expression: expr, result: evalOutcome.result },
                  },
                };
              }
              return {
                functionResponse: {
                  id: call.id,
                  name: call.name,
                  response: { expression: expr, error: evalOutcome.error },
                },
              };
            }
            return {
              functionResponse: {
                id: call.id,
                name: call.name ?? 'unknown',
                response: { error: 'Unsupported tool call' },
              },
            };
          });

          conversation.push({
            role: 'user',
            parts: responseParts,
          });
          continue;
        }

        finalText = roundText.trim();
        break;
      }

      if (clientClosed) {
        if (!res.writableEnded) res.end();
        return;
      }

      if (!finalText) {
        throw new Error(
          `Empty response received from tutor model (finishReason: ${lastFinishReason || 'unknown'}).`
        );
      }

      const lowerReply = finalText.toLowerCase();
      const matchedSources = uploadedNotes
        .filter((n) => lowerReply.includes(n.fileName.toLowerCase()))
        .slice(0, 6)
        .map((n) => ({ fileName: n.fileName, moduleName: n.moduleName }));
      const notFromNotes =
        uploadedNotes.length > 0 &&
        /not from course notes|not covered in your uploaded course notes/i.test(finalText);

      const updatedQuota = getQuotaStatus(caller, ip);
      sendSse('done', {
        reply: finalText,
        calculations,
        sources: matchedSources,
        notFromNotes,
        modelUsed: resolveActualTutorPreset(requestedPreset, modelRef),
        quota: {
          mode: updatedQuota.mode,
          unlimited: updatedQuota.unlimited,
          limit: updatedQuota.limit,
          used: updatedQuota.used,
          remaining: updatedQuota.remaining,
          globalGuestLimitReached: updatedQuota.globalGuestLimitReached,
          dayKey: updatedQuota.dayKey,
        },
      });
      if (!res.writableEnded) res.end();
    } catch (err) {
      if (caller.mode === 'user') {
        userUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used);
      } else {
        guestUsageMap.set(`${quota.dayKey}:${caller.id}`, quota.used);
        guestGlobalUsageMap.set(quota.dayKey, currentGlobalGuestUsed);
      }
      ipUsageMap.set(ipKey, currentIpUsed);

      const { status: errStatus, msg: errMsg } = getGeminiErrInfo(err);
      console.error('Tutor chat stream error:', errStatus, errMsg);
      const mapped = mapGeminiPublicError(err);
      sendSse('error', { error: mapped.message });
      if (!res.writableEnded) res.end();
    }
  });

  // Report wrong answer endpoint (signed-in student or guest)
  app.post('/api/reports', verifySafePostRequest, resolveCaller, (req: CallerRequest, res: Response) => {
    const body = req.body as {
      subjectId?: unknown;
      messageId?: unknown;
      reason?: unknown;
      details?: unknown;
      messageText?: unknown;
    };

    if (typeof body?.subjectId !== 'string' || !(body.subjectId in SUBJECT_MAP)) {
      res.status(400).json({ error: 'Invalid subject.' });
      return;
    }
    if (typeof body?.messageId !== 'string' || !body.messageId.trim() || body.messageId.length > 100) {
      res.status(400).json({ error: 'Invalid message reference.' });
      return;
    }
    if (typeof body?.reason !== 'string' || !ALLOWED_REPORT_REASONS.has(body.reason)) {
      res.status(400).json({ error: 'Please select a reason for reporting.' });
      return;
    }

    const details = typeof body.details === 'string' ? body.details.trim().slice(0, 500) : '';
    const messageExcerpt = typeof body.messageText === 'string' ? body.messageText.trim().slice(0, 1500) : '';

    try {
      saveReport({
        id: crypto.randomUUID(),
        createdAt: new Date().toISOString(),
        subjectId: body.subjectId as SubjectId,
        messageId: body.messageId.trim(),
        reason: body.reason,
        details,
        messageExcerpt,
      });
      res.status(201).json({ ok: true });
    } catch (err) {
      console.error('Failed to save report:', err);
      res.status(500).json({ error: 'Could not save report. Please try again.' });
    }
  });

  // Format messy WhatsApp announcement text into structured fields using Gemini JSON output
  app.post(
    '/api/announcements/format-whatsapp',
    verifySafePostRequest,
    resolveCaller,
    async (req: CallerRequest, res: Response) => {
      const caller = req.caller!;
      if (caller.mode !== 'user') {
        res.status(401).json({
          error: 'Please sign in with a verified Google account to use the AI WhatsApp formatter.',
        });
        return;
      }

      const body = req.body as { rawText?: unknown };
      const rawText = typeof body?.rawText === 'string' ? body.rawText.trim() : '';
      if (rawText.length < 5) {
        res.status(400).json({ error: 'Please paste a WhatsApp announcement message first.' });
        return;
      }
      if (rawText.length > 8000) {
        res.status(400).json({ error: 'Pasted WhatsApp text is too long (max 8,000 characters).' });
        return;
      }

      const ai = getGeminiClient();
      if (!ai) {
        res.status(503).json({
          error: 'GEMINI_API_KEY is missing on the server. Please configure it in Settings > Secrets.',
        });
        return;
      }

      const allowedCategories = ['Exam / Quiz', 'Lab Schedule', 'General Notice', 'Event'] as const;
      const allowedTargetGroups = [
        'All First-Years',
        'Computer Engineering',
        'Data Science',
        'AI & ML',
        'Civil Engineering',
      ] as const;
      const todayKey = getMauritiusDateKey();

      try {
        const modelRef: TutorModelRef = {
          current: 'gemini-4-hydrogen',
          thinkingLevel: ThinkingLevel.LOW,
        };

        const response = await generateWithRetryAndFallback(
          ai,
          {
            contents: [
              {
                role: 'user',
                parts: [
                  {
                    text: [
                      `You are formatting a campus WhatsApp notice for first-year students at VIT Mauritius. Today's date in Mauritius (UTC+4) is ${todayKey}.`,
                      'Convert the raw WhatsApp message below into a clean, structured university announcement:',
                      '- title: concise headline (max 120 chars, plain text, no emojis).',
                      '- category: pick the best match from: "Exam / Quiz", "Lab Schedule", "General Notice", "Event".',
                      '- targetGroup: pick the target student group from: "All First-Years", "Computer Engineering", "Data Science", "AI & ML", "Civil Engineering". Default to "All First-Years" if unclear or batch-wide.',
                      '- body: clean, readable Markdown summary using short bullet points ("- **Label**: detail") for times, rooms, syllabus, or action steps. Remove WhatsApp forwarding tags, phone numbers, and sender chat timestamps.',
                      '- expiryDate: if a deadline, exam, lab, or event date is mentioned, output YYYY-MM-DD; otherwise output "".',
                      '- linkUrl: if an http:// or https:// URL is mentioned in the message, return that exact URL; otherwise output "".',
                      '- pinned: true only if urgent (exam/quiz tomorrow or within 48h, class cancellation, or mandatory immediate deadline), else false.',
                      '',
                      'RAW WHATSAPP MESSAGE:',
                      '"""',
                      rawText,
                      '"""',
                    ].join('\n'),
                  },
                ],
              },
            ],
            config: {
              responseMimeType: 'application/json',
              responseSchema: {
                type: Type.OBJECT,
                properties: {
                  title: { type: Type.STRING },
                  category: { type: Type.STRING, enum: [...allowedCategories] },
                  targetGroup: { type: Type.STRING, enum: [...allowedTargetGroups] },
                  body: { type: Type.STRING },
                  expiryDate: { type: Type.STRING },
                  linkUrl: { type: Type.STRING },
                  pinned: { type: Type.BOOLEAN },
                },
                required: ['title', 'category', 'targetGroup', 'body', 'expiryDate', 'linkUrl', 'pinned'],
              },
              maxOutputTokens: 1200,
            },
          },
          modelRef
        );

        const rawJson = (response.text ?? '').trim();
        if (!rawJson) {
          throw new Error('Empty JSON returned from Gemini.');
        }

        const parsed = JSON.parse(rawJson) as Record<string, unknown>;
        const title =
          typeof parsed.title === 'string' && parsed.title.trim()
            ? parsed.title.trim().slice(0, 160)
            : 'Campus Announcement';
        const category =
          typeof parsed.category === 'string' &&
          (allowedCategories as readonly string[]).includes(parsed.category)
            ? parsed.category
            : 'General Notice';
        const targetGroup =
          typeof parsed.targetGroup === 'string' &&
          (allowedTargetGroups as readonly string[]).includes(parsed.targetGroup)
            ? parsed.targetGroup
            : 'All First-Years';
        const formattedBody =
          typeof parsed.body === 'string' && parsed.body.trim()
            ? parsed.body.trim().slice(0, 5000)
            : rawText.slice(0, 5000);

        const rawExpiry = typeof parsed.expiryDate === 'string' ? parsed.expiryDate.trim() : '';
        const expiryDate = /^\d{4}-\d{2}-\d{2}$/.test(rawExpiry) ? rawExpiry : undefined;

        let linkUrl: string | undefined;
        if (typeof parsed.linkUrl === 'string' && parsed.linkUrl.trim()) {
          const candidate = parsed.linkUrl.trim().slice(0, 500);
          try {
            const urlObj = new URL(candidate);
            if (urlObj.protocol === 'http:' || urlObj.protocol === 'https:') {
              linkUrl = candidate;
            }
          } catch {
            linkUrl = undefined;
          }
        }

        res.json({
          formatted: {
            title,
            category,
            targetGroup,
            body: formattedBody,
            expiryDate,
            linkUrl,
            pinned: Boolean(parsed.pinned),
          },
        });
      } catch (err) {
        const { status: errStatus, msg: errMsg } = getGeminiErrInfo(err);
        console.error('WhatsApp announcement format error:', errStatus, errMsg);
        const mapped = mapGeminiPublicError(err);
        res.status(mapped.status).json({ error: mapped.message });
      }
    }
  );

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req: Request, res: Response) => {
      res.sendFile(path.resolve(distDir, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`AppranVIT server listening on http://localhost:${PORT}`);
  });
}

startServer();
