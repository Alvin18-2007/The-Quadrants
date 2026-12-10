"""Ghost Paper - secure examination paper system (single-file backend).

PART 1  Adaptive paper generation (fixed conditions, slide 7)
          500 centres, 3,000 questions / 10 topics / 40 setters x 75
          90 questions per paper, 9 per topic (3 easy, 3 medium, 3 hard), max 6 per setter
          fairness: expected scores P(correct)=1/(1+exp(-(ability-b))) differ by < 0.5
                    marks between any two papers at ability -1, 0, +1
        Per-paper encryption: UTF-16 payload, unique 256-bit key + nonce, HMAC integrity
PART 2  Controlled release
          Shamir 3-of-5 trustee approval, trusted time-lock (nothing opens before T),
          reviewed-manifest check, share verification, 20-minute access window,
          hash-chained audit log
"""
import base64
import hashlib
import hmac
import json
import math
import random
import csv
import os
import secrets
import threading
import time
from collections import Counter, defaultdict
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Set, Tuple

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


# =====================================================================
# PART 2 - trustee-gated release (5 trustees, 3 approvals, 20-minute window)
# =====================================================================
PRIME = 2 ** 521 - 1               # Mersenne prime, larger than any 256-bit key
ACCESS_WINDOW_SECONDS = 20 * 60    # papers readable for exactly 20 minutes
NUM_TRUSTEES = 5
APPROVAL_THRESHOLD = 3             # set NUM_TRUSTEES = APPROVAL_THRESHOLD = 3 for "all 3 of 3"

Share = Tuple[int, int]            # (x, y) point on the Shamir polynomial


class AccessDenied(Exception):
    pass


class TimeLockActive(AccessDenied):
    pass


def _h(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


# ------------------------------------------------------ Shamir secret sharing
def split_secret(secret: bytes, n: int, k: int) -> List[Share]:
    if len(secret) != 32 or not (1 < k <= n):
        raise ValueError("need a 32-byte secret and 1 < k <= n")
    coeffs = [int.from_bytes(secret, "big")] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):                 # Horner evaluation mod PRIME
            y = (y * x + c) % PRIME
        shares.append((x, y))
    return shares


def recover_secret(shares: List[Share]) -> bytes:
    total = 0
    for i, (xi, yi) in enumerate(shares):
        num, den = 1, 1
        for j, (xj, _) in enumerate(shares):
            if i != j:
                num = (num * -xj) % PRIME
                den = (den * (xi - xj)) % PRIME
        total = (total + yi * num * pow(den, -1, PRIME)) % PRIME
    if total >= 1 << 256:
        raise ValueError("shares do not reconstruct a valid key")
    return total.to_bytes(32, "big")


# ------------------------------------------------- manifest (verifiable set)
def compute_manifest_hash(entries) -> str:
    """entries: iterable of (center_id, paper_hash). Any change to any paper
    assignment changes this hash, so trustees approve one exact paper set."""
    h = hashlib.sha256()
    for cid, ph in sorted(entries):
        h.update(f"{cid}:{ph}\n".encode("ascii"))
    return h.hexdigest()


# ------------------------------------------------------ trusted time service
class TimeService:
    """Independent trusted time service (the declared trust assumption).
    Holds one escrowed 'time key' per paper and refuses to release any of them
    before the release time T - even if every trustee and centre colludes.
    (The 20-minute close is enforced by the ReleaseController.)"""

    def __init__(self, release_time: float, clock: Callable[[], float] = time.time):
        self.release_time = release_time
        self._clock = clock
        self._escrow: Dict[int, bytes] = {}

    def escrow(self, center_id: int, key: bytes) -> None:
        self._escrow[center_id] = key

    def release(self, center_id: int) -> bytes:
        if self._clock() < self.release_time:
            raise TimeLockActive("time lock active: release time T not reached")
        return self._escrow[center_id]


# ------------------------------------------------------------ provisioning
@dataclass
class Trustee:
    trustee_id: int
    token: str                                              # trustee's secret credential
    shares: Dict[int, Share] = field(default_factory=dict)  # center_id -> share


@dataclass
class Provisioning:
    trustees: List[Trustee]
    centre_credentials: Dict[int, str]
    share_commitments: Dict[Tuple[int, int], str]           # (trustee_id, center_id) -> hash
    manifest_hash: str


def _commit(trustee_id: int, center_id: int, share: Share) -> str:
    return hashlib.sha256(f"{trustee_id}|{center_id}|{share[0]}|{share[1]}".encode()).hexdigest()


def provision(papers: List[ExamPaper], time_service: TimeService,
              num_trustees: int = NUM_TRUSTEES,
              threshold: int = APPROVAL_THRESHOLD) -> Provisioning:
    """Per paper:  key = trustee_part XOR time_part.
       - time_part  -> escrowed with the time service (released only at/after T)
       - trustee_part -> Shamir-split among trustees (needs `threshold` of them)
    Neither group alone can rebuild the key. After this call the authority should
    destroy decryption_keys.csv / the in-memory keys."""
    trustees = [Trustee(i + 1, secrets.token_urlsafe(32)) for i in range(num_trustees)]
    commitments: Dict[Tuple[int, int], str] = {}
    for p in papers:
        key = base64.urlsafe_b64decode(p.decryption_key.encode("ascii"))
        time_part = secrets.token_bytes(32)
        time_service.escrow(p.center_id, time_part)
        for t, share in zip(trustees, split_secret(_xor(key, time_part), num_trustees, threshold)):
            t.shares[p.center_id] = share
            commitments[(t.trustee_id, p.center_id)] = _commit(t.trustee_id, p.center_id, share)
    creds = {p.center_id: secrets.token_urlsafe(32) for p in papers}
    manifest = compute_manifest_hash((p.center_id, p.paper_hash) for p in papers)
    return Provisioning(trustees, creds, commitments, manifest)


# ------------------------------------------------------- release controller
class ReleaseController:
    def __init__(self, papers: List[ExamPaper], prov: Provisioning, time_service: TimeService,
                 threshold: int = APPROVAL_THRESHOLD, window_seconds: int = ACCESS_WINDOW_SECONDS,
                 clock: Callable[[], float] = time.time):
        # Holds ONLY ciphertext, hashes and commitments - never a key, token or share.
        self._papers = {p.center_id: (p.encrypted_code, p.paper_hash) for p in papers}
        self._trustee_hash = {t.trustee_id: _h(t.token) for t in prov.trustees}
        self._centre_hash = {c: _h(v) for c, v in prov.centre_credentials.items()}
        self._commitments = dict(prov.share_commitments)
        self.manifest_hash = prov.manifest_hash
        self._time = time_service
        self._not_before = time_service.release_time
        self.threshold = threshold
        self.window = window_seconds
        self._clock = clock

        self._submitted: Dict[int, Dict[int, Share]] = {}
        self._open_at: Optional[float] = None
        self._close_at: Optional[float] = None
        self._closed = False
        self._lock = threading.RLock()
        self._log: List[dict] = []

    # ---- hash-chained audit log (never records tokens, shares or keys)
    def _record(self, event: str, **detail) -> None:
        entry = {"ts": self._clock(), "event": event, "detail": detail,
                 "prev": self._log[-1]["hash"] if self._log else "0" * 64}
        entry["hash"] = hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()
        self._log.append(entry)

    def verify_log(self) -> bool:
        prev = "0" * 64
        for e in self._log:
            body = {k: e[k] for k in ("ts", "event", "detail", "prev")}
            digest = hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()
            if e["prev"] != prev or e["hash"] != digest:
                return False
            prev = e["hash"]
        return True

    @property
    def log(self) -> List[dict]:
        return list(self._log)

    # ---- window state
    def _refresh(self) -> None:
        if self._close_at is not None and not self._closed and self._clock() >= self._close_at:
            self._closed = True
            self._submitted.clear()               # purge every share; release is over for good
            self._record("WINDOW_CLOSED")

    def status(self) -> dict:
        with self._lock:
            self._refresh()
            now = self._clock()
            if self._closed:
                return {"state": "CLOSED"}
            if self._open_at is None:
                return {"state": "AWAITING_APPROVALS",
                        "approvals": f"{len(self._submitted)}/{self.threshold}"}
            if now < self._open_at:
                return {"state": "APPROVED_WAITING_FOR_START",
                        "opens_in_seconds": round(self._open_at - now)}
            return {"state": "OPEN", "seconds_left": round(self._close_at - now)}

    # ---- trustee approval ("green light")
    def submit_approval(self, trustee_id: int, token: str, shares: Dict[int, Share],
                        reviewed_manifest: str) -> dict:
        with self._lock:
            self._refresh()
            expected = self._trustee_hash.get(trustee_id)
            if expected is None or not hmac.compare_digest(expected, _h(token)):
                self._record("APPROVAL_REJECTED", trustee=trustee_id, reason="bad credential")
                raise AccessDenied("invalid trustee credential")
            if self._closed:
                self._record("APPROVAL_REJECTED", trustee=trustee_id, reason="window closed")
                raise AccessDenied("release window already closed")
            if trustee_id in self._submitted:
                self._record("APPROVAL_DUPLICATE", trustee=trustee_id)
                return self.status()              # never counts twice
            if not hmac.compare_digest(reviewed_manifest, self.manifest_hash):
                self._record("APPROVAL_REJECTED", trustee=trustee_id, reason="manifest mismatch")
                raise AccessDenied("approved paper set does not match the issued paper set")
            for cid in self._papers:              # every share must match its commitment
                sh = shares.get(cid)
                want = self._commitments.get((trustee_id, cid))
                if sh is None or want is None or not hmac.compare_digest(
                        want, _commit(trustee_id, cid, sh)):
                    self._record("APPROVAL_REJECTED", trustee=trustee_id,
                                 reason="invalid share", center=cid)
                    raise AccessDenied(f"invalid share for centre {cid}")

            self._submitted[trustee_id] = dict(shares)
            self._record("APPROVED", trustee=trustee_id, total=len(self._submitted))
            if self._open_at is None and len(self._submitted) >= self.threshold:
                self._open_at = max(self._clock(), self._not_before)
                self._close_at = self._open_at + self.window
                self._record("WINDOW_OPENED", opens_at=self._open_at, closes_at=self._close_at)
            return self.status()

    # ---- centre access (only while the window is open)
    def access_paper(self, center_id: int, credential: str) -> dict:
        with self._lock:
            self._refresh()
            expected = self._centre_hash.get(center_id)
            if expected is None or not hmac.compare_digest(expected, _h(credential)):
                self._record("ACCESS_DENIED", center=center_id, reason="bad credential")
                raise AccessDenied("invalid centre credential")
            state = self.status()["state"]
            if state != "OPEN":
                self._record("ACCESS_DENIED", center=center_id, reason=state)
                raise AccessDenied(f"paper not available: {state}")

            code, paper_hash = self._papers[center_id]
            use = sorted(self._submitted)[: self.threshold]
            try:
                trustee_part = recover_secret([self._submitted[t][center_id] for t in use])
                key = _xor(trustee_part, self._time.release(center_id))
                payload = decrypt_paper_payload(code, base64.urlsafe_b64encode(key).decode("ascii"))
                if hashlib.sha256(payload.encode("utf-8")).hexdigest() != paper_hash:
                    raise ValueError("paper hash mismatch")
            except AccessDenied:
                self._record("ACCESS_DENIED", center=center_id, reason="time lock")
                raise
            except ValueError as e:
                self._record("ACCESS_DENIED", center=center_id, reason="decryption failed")
                raise AccessDenied(f"decryption failed: {e}") from e

            obj = json.loads(payload)
            self._record("ACCESS_GRANTED", center=center_id)
            return {"paper_id": obj["paper_id"], "questions": obj["questions"],
                    "seconds_left": round(self._close_at - self._clock())}


# ------------------------------------------------------------------ export
def export_all(papers: List[ExamPaper], prov: Provisioning, out_dir: str = "output") -> None:
    """Writes (all in ascending paper order):
       encrypted_papers.json   -> distributed to centres and shown to trustees for review
       decryption_keys.csv     -> authority only; DELETE after provisioning
       trustee_N.json          -> each file goes ONLY to that trustee
       centre_credentials.csv  -> each credential goes ONLY to its centre"""
    os.makedirs(out_dir, exist_ok=True)
    ordered = sorted(papers, key=lambda p: p.center_id)

    with open(os.path.join(out_dir, "encrypted_papers.json"), "w", encoding="utf-8") as f:
        json.dump({"manifest_hash": prov.manifest_hash,
                   "papers": [{"center_id": p.center_id, "paper_id": p.paper_id,
                               "paper_hash": p.paper_hash, "encrypted_code": p.encrypted_code}
                              for p in ordered]}, f, indent=2)

    with open(os.path.join(out_dir, "decryption_keys.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["center_id", "paper_id", "decryption_key"])
        for p in ordered:
            w.writerow([p.center_id, p.paper_id, p.decryption_key])

    for t in prov.trustees:
        with open(os.path.join(out_dir, f"trustee_{t.trustee_id}.json"), "w", encoding="utf-8") as f:
            json.dump({"trustee_id": t.trustee_id, "token": t.token,
                       "shares": {str(c): [x, format(y, "x")] for c, (x, y) in t.shares.items()}}, f)

    with open(os.path.join(out_dir, "centre_credentials.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["center_id", "credential"])
        for c in sorted(prov.centre_credentials):
            w.writerow([c, prov.centre_credentials[c]])


# -------------------------------------------------------------------- demo
class FakeClock:
    def __init__(self, t: float = 1_000_000.0):
        self.t = t

    def __call__(self) -> float:
        return self.t

    def advance(self, seconds: float) -> None:
        self.t += seconds


def _expect_denied(fn, label: str) -> None:
    try:
        fn()
    except AccessDenied as e:
        print(f"  [OK] {label}: denied ({e})")
    else:
        raise AssertionError(f"{label}: should have been denied")


def run_demo() -> None:
    bank = generate_question_bank()
    papers = GhostPaperGenerator(bank).generate_all_papers()
    print("Paper audit:", json.dumps(audit_papers(papers, bank)))
    truth = {p.center_id: p.question_ids for p in papers}

    clock = FakeClock()
    T0 = clock() + 3600                                   # exam release time: +1 hour
    ts = TimeService(T0, clock)
    prov = provision(papers, ts)
    export_all(papers, prov, "output")
    ctl = ReleaseController(papers, prov, ts, clock=clock)
    T = {t.trustee_id: t for t in prov.trustees}
    creds = prov.centre_credentials
    M = prov.manifest_hash                                # what trustees computed when reviewing

    def approve(i, shares=None, manifest=M):
        return ctl.submit_approval(i, T[i].token, shares or T[i].shares, manifest)

    print("\n1. before approvals")
    print("  ", ctl.status())
    _expect_denied(lambda: ctl.access_paper(1, creds[1]), "centre 1 access")

    print("2. trustee approvals")
    _expect_denied(lambda: ctl.submit_approval(1, "wrong", T[1].shares, M), "forged trustee")
    _expect_denied(lambda: approve(1, manifest="0" * 64), "trustee reviewed a different paper set")
    bad = {c: (x, (y + 1) % PRIME) for c, (x, y) in T[2].shares.items()}
    _expect_denied(lambda: approve(2, shares=bad), "trustee 2 with corrupted shares")
    print("  ", approve(1), "(trustee 1)")
    print("  ", approve(1), "<- duplicate not counted")
    print("  ", approve(2), "(trustee 2 retries honestly)")
    print("  ", approve(3), "<- 3rd approval, but T is still 1h away")

    print("3. collusion before T: 3 trustees pool their shares")
    masked = recover_secret([T[i].shares[1] for i in (1, 2, 3)])
    try:
        decrypt_paper_payload(papers[0].encrypted_code, base64.urlsafe_b64encode(masked).decode())
    except ValueError:
        print("  [OK] pooled trustee shares alone cannot decrypt paper 1")
    _expect_denied(lambda: ts.release(1), "time service asked for key before T")
    _expect_denied(lambda: ctl.access_paper(1, creds[1]), "centre 1 access before T")

    print("4. access during the 20-minute window")
    clock.advance(3600 + 60)                              # now T+1min
    r = ctl.access_paper(1, creds[1])
    assert r["questions"] == truth[1] and len(r["questions"]) == 90
    print(f"   centre 1 got {r['paper_id']} ({len(r['questions'])} questions), {r['seconds_left']}s left")
    assert ctl.access_paper(500, creds[500])["questions"] == truth[500]
    _expect_denied(lambda: ctl.access_paper(1, creds[2]), "centre 1 using centre 2's credential")

    print("5. expiry")
    clock.advance(18 * 60 + 59)                           # T + 19:59
    print("  ", ctl.status())
    assert ctl.access_paper(250, creds[250])["questions"] == truth[250]
    clock.advance(2)                                      # T + 20:01
    print("  ", ctl.status())
    _expect_denied(lambda: ctl.access_paper(1, creds[1]), "centre 1 after 20 minutes")
    _expect_denied(lambda: approve(4), "late approval / re-open")

    print("6. audit log")
    print(f"   intact: {ctl.verify_log()} ({len(ctl.log)} events)")
    ctl._log[2]["detail"]["trustee"] = 99
    print(f"   after editing one entry: {ctl.verify_log()}")

    print("7. release time already passed -> window opens on the 3rd approval")
    c2 = FakeClock()
    ts2 = TimeService(c2(), c2)
    prov2 = provision(papers, ts2)
    ctl2 = ReleaseController(papers, prov2, ts2, clock=c2)
    for t in prov2.trustees[:3]:
        ctl2.submit_approval(t.trustee_id, t.token, t.shares, prov2.manifest_hash)
    print("  ", ctl2.status())
    assert ctl2.access_paper(7, prov2.centre_credentials[7])["questions"] == truth[7]
    print("\nAll checks passed. Output files written to ./output")
    print("REMINDER: delete output/decryption_keys.csv once shares are distributed.")


# =====================================================================
# PART 3 - JSON-lines worker: lets the JavaScript (Node) server drive this backend
# =====================================================================
def serve_stdio(release_in: int = 0, out_dir: str = "output") -> None:
    import sys
    bank = generate_question_bank()
    papers = GhostPaperGenerator(bank).generate_all_papers()
    audit_papers(papers, bank)
    ts = TimeService(time.time() + release_in)
    prov = provision(papers, ts)
    export_all(papers, prov, out_dir)
    ctl = ReleaseController(papers, prov, ts)
    text = {q.q_id: q.text for q in bank}
    public = [{"center_id": p.center_id, "paper_id": p.paper_id, "paper_hash": p.paper_hash}
              for p in sorted(papers, key=lambda p: p.center_id)]

    def handle(op: str, d: dict):
        if op == "status":
            return {"status": ctl.status(), "threshold": APPROVAL_THRESHOLD, "papers": len(public),
                    "manifest_hash": ctl.manifest_hash, "release_time": ts.release_time,
                    "window_minutes": ACCESS_WINDOW_SECONDS // 60}
        if op == "papers":
            return {"papers": public}
        if op == "log":
            return {"intact": ctl.verify_log(), "events": ctl.log[-12:][::-1]}
        if op == "approve":
            shares = {int(c): (int(x), int(y, 16)) for c, (x, y) in d["shares"].items()}
            return ctl.submit_approval(int(d["trustee_id"]), str(d["token"]), shares, str(d["manifest"]))
        if op == "access":
            r = ctl.access_paper(int(d["center_id"]), str(d["credential"]))
            r["questions"] = [{"id": q, "text": text[q]} for q in r["questions"]]
            return r
        raise KeyError(op)

    print(json.dumps({"ready": True}), flush=True)
    for line in sys.stdin:
        if not line.strip():
            continue
        req = json.loads(line)
        try:
            resp = {"id": req["id"], "code": 200, "data": handle(req["op"], req.get("data") or {})}
        except AccessDenied as e:
            resp = {"id": req["id"], "code": 403, "error": str(e)}
        except (KeyError, ValueError, TypeError):
            resp = {"id": req["id"], "code": 400, "error": "invalid request"}
        except Exception:
            resp = {"id": req["id"], "code": 500, "error": "server error"}
        print(json.dumps(resp), flush=True)


if __name__ == "__main__":
    import sys
    if "--worker" in sys.argv:
        i = sys.argv.index("--worker")
        serve_stdio(int(sys.argv[i + 1]) if len(sys.argv) > i + 1 else 0,
                    os.path.join(os.path.dirname(os.path.abspath(__file__)), "output"))
    else:
        run_demo()