<<<<<<< HEAD
"""Ghost Paper - paper generation backend (fixed spec: slide 7 of problem statement).

Fixed conditions enforced here:
  * 500 centres, 3,000 questions, 10 topics, 40 setters x 75 questions
  * 90 questions / paper, 9 per topic (3 easy + 3 medium + 3 hard), 1 mark each
  * max 6 questions per setter per paper
  * fairness: expected score P(correct)=1/(1+exp(-(ability-b))) must differ by
    < 0.5 marks between any two papers at ability -1, 0, +1
"""
import base64
import hashlib
import hmac
import json
import math
import random
import secrets
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List, Set, Tuple

NUM_TOPICS = 10
NUM_SETTERS = 40
QUESTIONS_PER_SETTER = 75
QUESTIONS_PER_PAPER = 90
PER_TOPIC = 9
PER_TOPIC_DIFF = 3            # 9 per topic / 3 difficulty levels
MAX_PER_SETTER = 6
ABILITIES = (-1.0, 0.0, 1.0)
MAX_SCORE_SPREAD = 0.5
REPAIR_TOLERANCE = 0.15       # each paper kept within +-0.15 of target => spread <= 0.3
DIFF_TO_B = {1: -1.0, 2: 0.0, 3: 1.0}
PAYLOAD_ENCODING = "utf-16-le"   # paper payload is UTF-16 encoded before encryption


@dataclass(frozen=True)
class Question:
    q_id: str
    topic_id: int
    setter_id: int
    difficulty: int      # 1 easy, 2 medium, 3 hard
    b: float             # IRT difficulty parameter
    text: str


@dataclass
class ExamPaper:
    center_id: int
    paper_id: str
    question_ids: List[str]
    total_difficulty: int
    expected_scores: Dict[float, float]
    setter_distribution: Dict[int, int]
    paper_hash: str
    encrypted_code: str
    decryption_key: str


def p_correct(ability: float, b: float) -> float:
    return 1.0 / (1.0 + math.exp(-(ability - b)))


def expected_scores(qs: List[Question]) -> Dict[float, float]:
    return {a: sum(p_correct(a, q.b) for q in qs) for a in ABILITIES}


# ----------------------------------------------------------------- crypto
def _derive(key: bytes, label: bytes) -> bytes:
    return hashlib.sha256(label + key).digest()


def encrypt_paper_payload(payload_text: str) -> Tuple[str, str]:
    """UTF-16 encode, then SHAKE-256 stream cipher + HMAC-SHA256 tag (encrypt-then-MAC).
    Every call draws a fresh random 256-bit key and 128-bit nonce, so each paper
    gets its own independent encryption."""
    key = secrets.token_bytes(32)
    nonce = secrets.token_bytes(16)
    pt = payload_text.encode(PAYLOAD_ENCODING)
    ks = hashlib.shake_256(_derive(key, b"enc") + nonce).digest(len(pt))
    ct = bytes(p ^ k for p, k in zip(pt, ks))
    tag = hmac.new(_derive(key, b"mac"), nonce + ct, hashlib.sha256).digest()
    code = base64.urlsafe_b64encode(nonce + ct + tag).decode("ascii")
    return code, base64.urlsafe_b64encode(key).decode("ascii")


def decrypt_paper_payload(encrypted_code: str, decryption_key: str) -> str:
    raw = base64.urlsafe_b64decode(encrypted_code.encode("ascii"))
    key = base64.urlsafe_b64decode(decryption_key.encode("ascii"))
    nonce, ct, tag = raw[:16], raw[16:-32], raw[-32:]
    good = hmac.new(_derive(key, b"mac"), nonce + ct, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, good):
        raise ValueError("Integrity check failed: wrong key or tampered payload")
    ks = hashlib.shake_256(_derive(key, b"enc") + nonce).digest(len(ct))
    return bytes(c ^ k for c, k in zip(ct, ks)).decode(PAYLOAD_ENCODING)


# ---------------------------------------------------------- question bank
def generate_question_bank(seed: int = 42) -> List[Question]:
    rng = random.Random(seed)
    setter_pool = [s for s in range(NUM_SETTERS) for _ in range(QUESTIONS_PER_SETTER)]
    rng.shuffle(setter_pool)
    per_topic = len(setter_pool) // NUM_TOPICS  # 300
    third = per_topic // 3

    questions: List[Question] = []
    idx = 0
    for topic_id in range(NUM_TOPICS):
        diffs = [1] * third + [2] * third + [3] * third
        rng.shuffle(diffs)
        for n in range(per_topic):
            q_id = f"T{topic_id:02d}-Q{n:03d}"
            d = diffs[n]
            b = DIFF_TO_B[d] + rng.gauss(0, 0.15)   # per-question calibration noise
            s = setter_pool[idx]
            questions.append(Question(q_id, topic_id, s, d, b,
                                      f"Question {q_id} | Topic {topic_id} | Setter {s} | Diff {d}"))
            idx += 1
    return questions


# -------------------------------------------------------------- generator
class GhostPaperGenerator:
    def __init__(self, bank: List[Question], num_centers: int = 500,
                 max_jaccard_similarity: float = 0.25, seed: int = 2026,
                 secure_random: bool = False):
        self.bank = bank
        self.num_centers = num_centers
        self.max_jaccard = max_jaccard_similarity
        # secure_random=True -> unpredictable selection (use for production)
        self.rng = random.SystemRandom() if secure_random else random.Random(seed)
        self.by_slot: Dict[Tuple[int, int], List[Question]] = defaultdict(list)
        for q in bank:
            self.by_slot[(q.topic_id, q.difficulty)].append(q)
        self.q_usage: Counter = Counter()
        self.setter_usage: Counter = Counter()
        n = len(bank)
        self.target = {a: QUESTIONS_PER_PAPER * sum(p_correct(a, q.b) for q in bank) / n
                       for a in ABILITIES}

    @staticmethod
    def _jaccard(a: Set[str], b: Set[str]) -> float:
        u = len(a | b)
        return len(a & b) / u if u else 0.0

    def _deviation(self, scores: Dict[float, float]) -> float:
        return max(abs(scores[a] - self.target[a]) for a in ABILITIES)

    def _select(self) -> List[Question] | None:
        chosen: List[Question] = []
        setter_counts: Counter = Counter()
        slots = [(t, d) for t in range(NUM_TOPICS) for d in (1, 2, 3)]
        self.rng.shuffle(slots)
        for slot in slots:
            pool = list(self.by_slot[slot])
            for _ in range(PER_TOPIC_DIFF):
                cands = [q for q in pool if setter_counts[q.setter_id] < MAX_PER_SETTER]
                if not cands:
                    return None
                # prefer rarely used questions AND rarely exposed setters
                w = [1.0 / ((1 + self.q_usage[q.q_id]) * (1 + setter_counts[q.setter_id]) ** 2
                            * (1 + self.setter_usage[q.setter_id] / 200.0)) for q in cands]
                pick = self.rng.choices(cands, weights=w, k=1)[0]
                chosen.append(pick)
                setter_counts[pick.setter_id] += 1
                pool.remove(pick)
        return chosen

    def _repair(self, paper: List[Question], iters: int = 600) -> List[Question]:
        """Swap questions within the same (topic, difficulty) slot to pull the
        expected scores toward the global target, keeping all constraints."""
        paper = list(paper)
        cur = self._deviation(expected_scores(paper))
        ids = {q.q_id for q in paper}
        sc = Counter(q.setter_id for q in paper)
        for _ in range(iters):
            if cur <= REPAIR_TOLERANCE:
                break
            i = self.rng.randrange(len(paper))
            old = paper[i]
            new = self.rng.choice(self.by_slot[(old.topic_id, old.difficulty)])
            if new.q_id in ids:
                continue
            if new.setter_id != old.setter_id and sc[new.setter_id] >= MAX_PER_SETTER:
                continue
            trial = paper[:i] + [new] + paper[i + 1:]
            d = self._deviation(expected_scores(trial))
            if d < cur:
                ids.remove(old.q_id); ids.add(new.q_id)
                sc[old.setter_id] -= 1; sc[new.setter_id] += 1
                paper, cur = trial, d
        return paper

    def _build_paper(self, center_id: int, existing: List[Set[str]]) -> ExamPaper:
        for _ in range(500):
            sel = self._select()
            if sel is None:
                continue
            sel = self._repair(sel)
            if self._deviation(expected_scores(sel)) > REPAIR_TOLERANCE:
                continue
            ids = {q.q_id for q in sel}
            if any(self._jaccard(ids, p) > self.max_jaccard for p in existing):
                continue

            sel.sort(key=lambda q: (q.topic_id, q.q_id))
            ordered = [q.q_id for q in sel]
            for q in sel:
                self.q_usage[q.q_id] += 1
                self.setter_usage[q.setter_id] += 1

            paper_id = f"PAPER-{center_id:03d}"
            payload = json.dumps({"center_id": center_id, "paper_id": paper_id,
                                  "questions": ordered}, sort_keys=True)
            code, key = encrypt_paper_payload(payload)
            return ExamPaper(
                center_id=center_id, paper_id=paper_id, question_ids=ordered,
                total_difficulty=sum(q.difficulty for q in sel),
                expected_scores={a: round(v, 4) for a, v in expected_scores(sel).items()},
                setter_distribution=dict(sorted(Counter(q.setter_id for q in sel).items())),
                paper_hash=hashlib.sha256(payload.encode()).hexdigest(),
                encrypted_code=code, decryption_key=key)
        raise RuntimeError(f"Failed to generate valid paper for centre {center_id}")

    def generate_all_papers(self) -> List[ExamPaper]:
        papers, existing = [], []
        for cid in range(1, self.num_centers + 1):
            p = self._build_paper(cid, existing)
            papers.append(p)
            existing.append(set(p.question_ids))
        papers.sort(key=lambda p: p.center_id)   # strict ascending: PAPER-001 ... PAPER-500
        return papers


# ------------------------------------------------------------------ audit
def audit_papers(papers: List[ExamPaper], bank: List[Question]) -> dict:
    lookup = {q.q_id: q for q in bank}
    assert len(papers) == 500, f"Expected 500 papers, got {len(papers)}"
    hashes, keys, nonces, sets = set(), set(), set(), []
    max_setter = 0
    ids_in_order = [p.center_id for p in papers]
    assert ids_in_order == sorted(ids_in_order) == list(range(1, 501)), "Papers not ascending"
    for p in papers:
        nonce = base64.urlsafe_b64decode(p.encrypted_code.encode("ascii"))[:16]
        assert nonce not in nonces, f"{p.paper_id}: nonce reused"
        nonces.add(nonce)
        qs = [lookup[i] for i in p.question_ids]
        assert len(qs) == QUESTIONS_PER_PAPER == len(set(p.question_ids)), p.paper_id
        assert p.paper_hash not in hashes and p.decryption_key not in keys, p.paper_id
        hashes.add(p.paper_hash); keys.add(p.decryption_key)

        obj = json.loads(decrypt_paper_payload(p.encrypted_code, p.decryption_key))
        assert obj["questions"] == p.question_ids, f"{p.paper_id}: decrypt mismatch"
        canon = json.dumps(obj, sort_keys=True)
        assert hashlib.sha256(canon.encode()).hexdigest() == p.paper_hash, p.paper_id

        tc = Counter(q.topic_id for q in qs)
        assert len(tc) == NUM_TOPICS and all(v == PER_TOPIC for v in tc.values()), p.paper_id
        td = Counter((q.topic_id, q.difficulty) for q in qs)
        assert all(v == PER_TOPIC_DIFF for v in td.values()) and len(td) == 30, p.paper_id
        sc = Counter(q.setter_id for q in qs)
        assert max(sc.values()) <= MAX_PER_SETTER, f"{p.paper_id}: setter cap exceeded"
        max_setter = max(max_setter, max(sc.values()))
        sets.append(set(p.question_ids))

    spreads = {}
    for a in ABILITIES:
        vals = [sum(p_correct(a, lookup[i].b) for i in p.question_ids) for p in papers]
        spreads[a] = max(vals) - min(vals)
        assert spreads[a] < MAX_SCORE_SPREAD, f"Score spread {spreads[a]:.3f} at ability {a}"

    max_j = 0.0
    for i in range(len(sets)):
        for j in range(i + 1, len(sets)):
            u = len(sets[i] | sets[j])
            max_j = max(max_j, len(sets[i] & sets[j]) / u)

    usage = Counter(i for p in papers for i in p.question_ids)
    return {"papers": len(papers), "max_per_setter": max_setter,
            "score_spread": {str(a): round(s, 3) for a, s in spreads.items()},
            "max_pairwise_jaccard": round(max_j, 4),
            "question_usage_min_max": (min(usage.values()), max(usage.values())),
            "unique_questions_used": len(usage)}


# ----------------------------------------------------------------- export
def export_papers_and_keys(papers: List[ExamPaper], out_dir: str = ".") -> Tuple[str, str]:
    """Write two SEPARATE files, both in ascending paper order:
       encrypted_papers.json  - what gets distributed to centres (no keys)
       decryption_keys.csv    - kept by the authority / split among trustees
    """
    import csv
    import os
    os.makedirs(out_dir, exist_ok=True)
    ordered = sorted(papers, key=lambda p: p.center_id)

    papers_path = os.path.join(out_dir, "encrypted_papers.json")
    with open(papers_path, "w", encoding="utf-8") as f:
        json.dump([{"center_id": p.center_id, "paper_id": p.paper_id,
                    "paper_hash": p.paper_hash, "encrypted_code": p.encrypted_code}
                   for p in ordered], f, indent=2)

    keys_path = os.path.join(out_dir, "decryption_keys.csv")
    with open(keys_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["center_id", "paper_id", "decryption_key"])
        for p in ordered:
            w.writerow([p.center_id, p.paper_id, p.decryption_key])
    return papers_path, keys_path


if __name__ == "__main__":
    bank = generate_question_bank()
    papers = GhostPaperGenerator(bank).generate_all_papers()
    print(json.dumps(audit_papers(papers, bank), indent=2))
    pp, kp = export_papers_and_keys(papers, "output")
    print("Wrote", pp, "and", kp)
=======
>>>>>>> 07ebb80f01e1200767631e08fe7837f6fccfcd35
