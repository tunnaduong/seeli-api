import { Hono } from 'hono';
import { one, all, run } from './db.js';
import { requireUser } from './auth.js';
import { body } from './routes.js';

/**
 * Experiment survey: shown once after 3, 14 and 30 days from sign-up.
 * Question ids are shared across milestones where the wording is the same,
 * so answers can be compared over time.
 */
const DAY = 86_400_000;
export const MILESTONES = [3, 14, 30];

const SCALE = { type: 'scale', min: 1, max: 5 };
const choice = (id, prompt, options) => ({ id, type: 'choice', prompt, options });
const multi = (id, prompt, options) => ({ id, type: 'multi', prompt, options });
const text = (id, prompt) => ({ id, type: 'text', prompt, max: 1000 });
const scale = (id, prompt, low, high) => ({ ...SCALE, id, prompt, low, high });
const opt = (...labels) => labels.map((label, i) => ({ value: ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h', 'i', 'j'][i], label }));

const ATTENTION = scale('attention', 'Từ khi bắt đầu sử dụng SEELI, bạn có chú ý đến cảnh vật hoặc những điều xung quanh mình nhiều hơn trước không?', 'Hoàn toàn không', 'Nhiều hơn rõ rệt');

export const QUESTIONS = {
  3: [
    ATTENTION,
    multi('camera_change', 'Khi chụp ảnh bằng SEELI, bạn có cảm thấy khác với cách mình thường chụp ảnh không?',
      opt('Tôi ít quan tâm hơn đến việc ảnh có đẹp hay không', 'Tôi chụp những thứ mà tôi muốn lưu lại', 'Tôi ít nghĩ hơn về việc người khác sẽ nhìn bức ảnh như thế nào', 'Tôi quan sát xung quanh nhiều hơn', 'Không có gì khác biệt', 'Khác')),
    choice('no_preview', 'Bạn cảm thấy thế nào về việc không thể xem ngay bức ảnh sau khi chụp?',
      opt('Rất thích', 'Thích', 'Không có cảm nhận rõ ràng', 'Hơi bất tiện', 'Rất bất tiện')),
    scale('phone_away', 'Bạn có cảm thấy SEELI giúp mình rời mắt khỏi điện thoại và chú ý đến thế giới xung quanh nhiều hơn không?', 'Hoàn toàn không', 'Hoàn toàn đúng'),
    choice('noticed_missed', 'Trong 3 ngày qua, có điều gì mà bạn cảm thấy mình đã chú ý đến nhờ SEELI, dù bình thường có thể đã bỏ qua không?',
      opt('Có', 'Có một chút', 'Không', 'Không biết')),
    text('memorable', 'Trong 3 ngày qua, hãy chia sẻ một điều hoặc một khoảnh khắc đáng nhớ khi sử dụng SEELI.'),
  ],
  14: [
    ATTENTION,
    choice('wants_to_capture', 'Ngay cả khi không sử dụng SEELI, bạn có nhận ra những điều khiến mình muốn chụp lại không?',
      opt('Thường xuyên', 'Thỉnh thoảng', 'Hiếm khi', 'Hoàn toàn không')),
    scale('own_eyes', 'Khi sử dụng SEELI, bạn có bắt đầu quan tâm nhiều hơn đến việc “mình đã nhìn thấy gì” thay vì “người khác sẽ nhìn mình như thế nào” không?', 'Hoàn toàn không', 'Hoàn toàn đúng'),
    choice('phone_use', 'Từ khi sử dụng SEELI, bạn có cảm thấy cách mình sử dụng điện thoại thay đổi không?',
      opt('Giảm', 'Giảm một chút', 'Không thay đổi', 'Tăng một chút', 'Tăng', 'Không biết')),
    scale('others_view', 'Khi xem ảnh của người khác, bạn có quan tâm đến việc “người đó đã nhìn thấy điều gì” không?', 'Hoàn toàn không', 'Rất nhiều'),
    text('change_text', 'Từ khi bắt đầu sử dụng SEELI, nếu có thay đổi nào trong cách bạn “nhìn” hoặc quan sát cuộc sống hằng ngày, hãy chia sẻ.'),
  ],
  30: [
    ATTENTION,
    choice('finding', 'So với trước khi sử dụng SEELI, cảm giác “tìm thấy một điều gì đó trong cuộc sống hằng ngày” của bạn có thay đổi không?',
      opt('Thay đổi rất nhiều', 'Có thay đổi một chút', 'Không thay đổi', 'Không biết')),
    choice('would_miss', 'Có điều gì mà bạn nghĩ rằng nếu không sử dụng SEELI thì có lẽ mình đã không chú ý đến không?',
      opt('Có', 'Không', 'Không biết')),
    text('meeting_past', 'Bạn cảm thấy việc gặp lại những bức ảnh hoặc những điều mình đã ghi lại sau một khoảng thời gian có ý nghĩa như thế nào?'),
    choice('looks_different', 'Khi nhìn lại những bức ảnh mình đã chụp trước đây, bạn có từng cảm thấy chúng “trông khác với lúc mình chụp” không?',
      opt('Thường xuyên', 'Thỉnh thoảng', 'Hiếm khi', 'Hoàn toàn không')),
    multi('changes', 'Bạn có cảm nhận những thay đổi nào sau đây khi sử dụng SEELI? (Có thể chọn nhiều)',
      opt('Tôi quan sát cảnh vật xung quanh nhiều hơn', 'Tôi nhận ra những điều mà trước đây thường bỏ qua', 'Tôi bắt đầu thích việc chụp ảnh hơn', 'Tôi ít quan tâm hơn đến việc ảnh có “đẹp” hay không', 'Tôi chụp ảnh cho bản thân nhiều hơn thay vì để cho người khác xem', 'Tôi dành nhiều thời gian hơn để rời khỏi điện thoại và chú ý đến thế giới thực', 'Tôi cảm nhận được góc nhìn của người khác thông qua ảnh của họ', 'Tôi có thể nhìn lại ký ức của mình từ một góc độ khác', 'Tôi không cảm thấy có thay đổi đặc biệt nào', 'Khác')),
    text('one_word', 'Nếu dùng một câu để diễn tả SEELI, đối với bạn SEELI là một ứng dụng như thế nào?'),
    text('feedback', 'Sau khi sử dụng SEELI, hãy tự do chia sẻ điều bạn thấy “tốt”, “bất tiện” hoặc “nên thay đổi”.'),
  ],
};

const questionsOf = (m) => QUESTIONS[m].map((q) => ({ ...q, options: q.options?.map((o) => ({ value: o.value, label: o.label })) }));

/** Earliest milestone that has been reached and not answered yet. */
async function dueMilestone(user, now = Date.now()) {
  const days = (now - user.created_at) / DAY;
  const answered = new Set((await all('SELECT milestone FROM survey_responses WHERE user_id = ?', user.id)).map((r) => r.milestone));
  return MILESTONES.find((m) => days >= m && !answered.has(m)) ?? null;
}

/** Checks one answer against its question. Returns the normalised value or undefined when invalid. */
function normalise(q, v) {
  if (q.type === 'scale') {
    const n = Number(v);
    return Number.isInteger(n) && n >= q.min && n <= q.max ? n : undefined;
  }
  if (q.type === 'choice') return q.options.some((o) => o.value === v) ? v : undefined;
  if (q.type === 'multi') {
    if (!Array.isArray(v)) return undefined;
    const allowed = new Set(q.options.map((o) => o.value));
    return v.every((x) => allowed.has(x)) ? [...new Set(v)] : undefined;
  }
  if (q.type === 'text') return typeof v === 'string' ? v.trim().slice(0, q.max) : undefined;
  return undefined;
}

export const survey = new Hono();
survey.use('*', requireUser);

/** Which survey (if any) this user should answer now. */
survey.get('/due', async (c) => {
  const u = c.get('user');
  const milestone = await dueMilestone(u);
  if (!milestone) return c.json({ milestone: null });
  return c.json({ milestone, questions: questionsOf(milestone) });
});

survey.post('/:milestone', async (c) => {
  const u = c.get('user');
  const milestone = Number(c.req.param('milestone'));
  if (!QUESTIONS[milestone]) return c.json({ error: 'not_found' }, 404);
  if (await one('SELECT 1 FROM survey_responses WHERE user_id = ? AND milestone = ?', u.id, milestone)) {
    return c.json({ error: 'already_answered' }, 409);
  }
  if ((Date.now() - u.created_at) / DAY < milestone) return c.json({ error: 'not_yet' }, 403);
  const b = await body(c);
  const answers = {};
  for (const q of QUESTIONS[milestone]) {
    const v = normalise(q, b.answers?.[q.id]);
    if (v === undefined) {
      if (q.type === 'text' && b.answers?.[q.id] === undefined) { answers[q.id] = ''; continue; }
      return c.json({ error: 'invalid_answer', question: q.id }, 400);
    }
    answers[q.id] = v;
  }
  await run('INSERT INTO survey_responses (user_id, milestone, answers, created_at) VALUES (?, ?, ?, ?)',
    u.id, milestone, JSON.stringify(answers), Date.now());
  return c.json({ ok: true });
});

/** CSV of every response, one row per user and milestone. Used from the admin area. */
export async function surveyCsv() {
  const cols = [...new Set(Object.values(QUESTIONS).flat().map((q) => q.id))];
  const rows = await all(`SELECT s.user_id, u.handle, u.created_at AS signed_up, s.milestone, s.answers, s.created_at AS answered
    FROM survey_responses s JOIN users u ON u.id = s.user_id ORDER BY s.milestone, s.created_at`);
  const esc = (v) => {
    if (v === null || v === undefined) return '';
    const s = String(v);
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  };
  const iso = (ms) => (ms == null ? '' : new Date(ms).toISOString());
  const header = ['user_id', 'handle', 'signed_up', 'milestone', 'answered_at', ...cols];
  const lines = [header.join(',')];
  for (const r of rows) {
    const a = JSON.parse(r.answers || '{}');
    lines.push([r.user_id, r.handle, iso(r.signed_up), r.milestone, iso(r.answered),
      ...cols.map((id) => (Array.isArray(a[id]) ? a[id].join(';') : a[id]))].map(esc).join(','));
  }
  return lines.join('\n') + '\n';
}

/**
 * Admin summary: per milestone, how many people could answer and did, and for each question
 * the averages / counts. Free-text answers are listed without names.
 */
export async function surveySummary(now = Date.now()) {
  const rows = await all('SELECT milestone, answers, created_at FROM survey_responses ORDER BY created_at DESC');
  const out = { generatedAt: new Date(now).toISOString(), milestones: [] };
  for (const m of MILESTONES) {
    const eligible = (await one('SELECT COUNT(*) AS n FROM users WHERE created_at <= ?', now - m * DAY))?.n ?? 0;
    const mine = rows.filter((r) => r.milestone === m).map((r) => ({ a: JSON.parse(r.answers || '{}'), at: r.created_at }));
    const questions = QUESTIONS[m].map((q) => {
      const base = { id: q.id, type: q.type, prompt: q.prompt };
      const vals = mine.map((r) => r.a[q.id]).filter((v) => v !== undefined && v !== '' && !(Array.isArray(v) && !v.length));
      if (q.type === 'scale') {
        const dist = Array.from({ length: q.max - q.min + 1 }, (_, i) => ({ value: q.min + i, count: 0 }));
        for (const v of vals) { const d = dist.find((x) => x.value === v); if (d) d.count++; }
        const avg = vals.length ? vals.reduce((s, v) => s + v, 0) / vals.length : null;
        return { ...base, low: q.low, high: q.high, answered: vals.length, average: avg, distribution: dist };
      }
      if (q.type === 'choice' || q.type === 'multi') {
        const counts = q.options.map((o) => ({
          value: o.value, label: o.label,
          count: vals.filter((v) => (Array.isArray(v) ? v.includes(o.value) : v === o.value)).length,
        }));
        return { ...base, answered: vals.length, options: counts };
      }
      const texts = mine.filter((r) => typeof r.a[q.id] === 'string' && r.a[q.id].trim())
        .map((r) => ({ text: r.a[q.id], at: new Date(r.at).toISOString() }));
      return { ...base, answered: texts.length, texts: texts.slice(0, 300) };
    });
    out.milestones.push({ milestone: m, eligible, responses: mine.length, questions });
  }
  // The question asked at every milestone, side by side.
  out.attention = out.milestones.map((x) => {
    const q = x.questions.find((qq) => qq.id === 'attention');
    return { milestone: x.milestone, answered: q?.answered ?? 0, average: q?.average ?? null };
  });
  return out;
}
