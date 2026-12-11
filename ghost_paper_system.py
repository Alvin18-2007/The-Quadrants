"""
PART 1  Adaptive paper generation (fixed conditions, slide 7)
          500 centres (1-400 Online, 401-500 Offline = 20%),
          3,000 questions / 10 topics / 40 setters x 75
          90 questions per paper, 9 per topic (3 easy, 3 medium, 3 hard), max 6 per setter
          fairness: expected scores P(correct)=1/(1+exp(-(ability-b))) differ by < 0.5
                    marks between any two papers at ability -1, 0, +1
        Per-paper encryption: UTF-16 payload, unique 256-bit key + nonce, HMAC integrity
PART 2  Controlled release
          Online: Shamir 3-of-5 trustee approval, trusted time-lock (nothing opens before T),
                  reviewed-manifest check, share verification, 20-minute access window,
                  auto-live online approval, student-only view, hash-chained audit log.
          Offline (centres 401-500): Opens 1.5 hours (5400s) before T, 2-of-2 offline trustee
                  approval, 4 jumbled sets (A-D), compact <= 200-byte release payload.
"""
import base64
import csv
import hashlib
import hmac
import json
import math
import os
import random
import secrets
import struct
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
PER_TOPIC_DIFF = 3
MAX_PER_SETTER = 6
ABILITIES = (-1.0, 0.0, 1.0)
MAX_SCORE_SPREAD = 0.5
REPAIR_TOLERANCE = 0.15
DIFF_TO_B = {1: -1.0, 2: 0.0, 3: 1.0}
PAYLOAD_ENCODING = "utf-16-le"

# Online vs Offline split (20% offline = centres 401..500)
OFFLINE_CENTER_START = 401
OFFLINE_LEAD_SECONDS = 90 * 60       # 1.5 hours before exam T
OFFLINE_NUM_TRUSTEES = 2
OFFLINE_SET_LABELS = ("A", "B", "C", "D")
OFFLINE_MAX_PAYLOAD_BYTES = 200


@dataclass(frozen=True)
class Question:
    q_id: str
    topic_id: int
    setter_id: int
    difficulty: int
    b: float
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
    is_offline: bool = False


def p_correct(ability: float, b: float) -> float:
    return 1.0 / (1.0 + math.exp(-(ability - b)))


def expected_scores(qs: List[Question]) -> Dict[float, float]:
    return {a: sum(p_correct(a, q.b) for q in qs) for a in ABILITIES}


# ----------------------------------------------------------------- crypto
def _derive(key: bytes, label: bytes) -> bytes:
    return hashlib.sha256(label + key).digest()


def encrypt_paper_payload(payload_text: str) -> Tuple[str, str]:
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
    per_topic = len(setter_pool) // NUM_TOPICS
    third = per_topic // 3

    questions: List[Question] = []
    idx = 0
    for topic_id in range(NUM_TOPICS):
        diffs = [1] * third + [2] * third + [3] * third
        rng.shuffle(diffs)
        for n in range(per_topic):
            q_id = f"T{topic_id:02d}-Q{n:03d}"
            d = diffs[n]
            b = DIFF_TO_B[d] + rng.gauss(0, 0.15)
            s = setter_pool[idx]
            questions.append(Question(
                q_id, topic_id, s, d, b,
                f"Question {q_id} | Topic {topic_id} | Diff {d}"
            ))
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

    def _select(self) -> Optional[List[Question]]:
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
                w = [
                    1.0 / (
                        (1 + self.q_usage[q.q_id])
                        * ((1 + setter_counts[q.setter_id]) ** 2)
                        * (1 + self.setter_usage[q.setter_id] / 200.0)
                    )
                    for q in cands
                ]
                pick = self.rng.choices(cands, weights=w, k=1)[0]
                chosen.append(pick)
                setter_counts[pick.setter_id] += 1
                pool.remove(pick)
        return chosen

    def _repair(self, paper: List[Question], iters: int = 600) -> List[Question]:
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
                ids.remove(old.q_id)
                ids.add(new.q_id)
                sc[old.setter_id] -= 1
                sc[new.setter_id] += 1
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
                encrypted_code=code, decryption_key=key,
                is_offline=(center_id >= OFFLINE_CENTER_START))
        raise RuntimeError(f"Failed to generate valid paper for centre {center_id}")

    def generate_all_papers(self) -> List[ExamPaper]:
        papers, existing = [], []
        for cid in range(1, self.num_centers + 1):
            p = self._build_paper(cid, existing)
            papers.append(p)
            existing.append(set(p.question_ids))
        papers.sort(key=lambda p: p.center_id)
        return papers


# ------------------------------------------------------------------ audit
def audit_papers(papers: List[ExamPaper], bank: List[Question]) -> dict:
    lookup = {q.q_id: q for q in bank}
    assert len(papers) == 500, f"Expected 500 papers, got {len(papers)}"
    hashes, keys, nonces, sets = set(), set(), set(), []
    max_setter = 0
    for p in papers:
        nonce = base64.urlsafe_b64decode(p.encrypted_code.encode("ascii"))[:16]
        assert nonce not in nonces, f"{p.paper_id}: nonce reused"
        nonces.add(nonce)
        qs = [lookup[i] for i in p.question_ids]
        assert len(qs) == QUESTIONS_PER_PAPER == len(set(p.question_ids)), p.paper_id
        assert p.paper_hash not in hashes and p.decryption_key not in keys, p.paper_id
        hashes.add(p.paper_hash)
        keys.add(p.decryption_key)

        obj = json.loads(decrypt_paper_payload(p.encrypted_code, p.decryption_key))
        assert obj["questions"] == p.question_ids, f"{p.paper_id}: decrypt mismatch"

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

    return {"papers": len(papers), "max_per_setter": max_setter,
            "score_spread": {str(a): round(s, 3) for a, s in spreads.items()}}


# =====================================================================
# PART 2 - trustee-gated release (Online 3-of-5 + Offline 2-of-2)
# =====================================================================
PRIME = 2 ** 521 - 1
ACCESS_WINDOW_SECONDS = 20 * 60
NUM_TRUSTEES = 5
APPROVAL_THRESHOLD = 3

Share = Tuple[int, int]


class AccessDenied(Exception):
    pass


class TimeLockActive(AccessDenied):
    pass


def _h(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()


def _xor(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def split_secret(secret: bytes, n: int, k: int) -> List[Share]:
    if len(secret) != 32 or not (1 < k <= n):
        raise ValueError("need a 32-byte secret and 1 < k <= n")
    coeffs = [int.from_bytes(secret, "big")] + [secrets.randbelow(PRIME) for _ in range(k - 1)]
    shares = []
    for x in range(1, n + 1):
        y = 0
        for c in reversed(coeffs):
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


def compute_manifest_hash(entries) -> str:
    h = hashlib.sha256()
    for cid, ph in sorted(entries):
        h.update(f"{cid}:{ph}\n".encode("ascii"))
    return h.hexdigest()


class TimeService:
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


@dataclass
class Trustee:
    trustee_id: int
    token: str
    shares: Dict[int, Share] = field(default_factory=dict)


@dataclass
class OfflineTrustee:
    trustee_id: int
    token: str
    shares: Dict[int, Share] = field(default_factory=dict)


@dataclass
class Provisioning:
    trustees: List[Trustee]
    offline_trustees: List[OfflineTrustee]
    centre_credentials: Dict[int, str]
    share_commitments: Dict[Tuple[int, int], str]
    offline_commitments: Dict[Tuple[int, int], str]
    manifest_hash: str


def _commit(trustee_id: int, center_id: int, share: Share) -> str:
    return hashlib.sha256(f"{trustee_id}|{center_id}|{share[0]}|{share[1]}".encode()).hexdigest()


def provision(papers: List[ExamPaper], time_service: TimeService,
              num_trustees: int = NUM_TRUSTEES,
              threshold: int = APPROVAL_THRESHOLD) -> Provisioning:
    trustees = [Trustee(i + 1, secrets.token_urlsafe(32)) for i in range(num_trustees)]
    offline_trustees = [OfflineTrustee(i + 1, secrets.token_urlsafe(32))
                        for i in range(OFFLINE_NUM_TRUSTEES)]
    commitments: Dict[Tuple[int, int], str] = {}
    offline_commitments: Dict[Tuple[int, int], str] = {}

    for p in papers:
        key = base64.urlsafe_b64decode(p.decryption_key.encode("ascii"))
        time_part = secrets.token_bytes(32)
        time_service.escrow(p.center_id, time_part)
        for t, share in zip(trustees, split_secret(_xor(key, time_part), num_trustees, threshold)):
            t.shares[p.center_id] = share
            commitments[(t.trustee_id, p.center_id)] = _commit(t.trustee_id, p.center_id, share)

        if p.is_offline:
            for ot, oshare in zip(offline_trustees, split_secret(key, OFFLINE_NUM_TRUSTEES, 2)):
                ot.shares[p.center_id] = oshare
                offline_commitments[(ot.trustee_id, p.center_id)] = _commit(
                    ot.trustee_id, p.center_id, oshare
                )

    creds = {p.center_id: secrets.token_urlsafe(32) for p in papers}
    manifest = compute_manifest_hash((p.center_id, p.paper_hash) for p in papers)
    return Provisioning(trustees, offline_trustees, creds, commitments, offline_commitments, manifest)


class ReleaseController:
    def __init__(self, papers: List[ExamPaper], prov: Provisioning, time_service: TimeService,
                 threshold: int = APPROVAL_THRESHOLD, window_seconds: int = ACCESS_WINDOW_SECONDS,
                 clock: Callable[[], float] = time.time):
        self._papers = {p.center_id: (p.encrypted_code, p.paper_hash, p.is_offline) for p in papers}
        self._trustee_hash = {t.trustee_id: _h(t.token) for t in prov.trustees}
        self._offline_trustee_hash = {t.trustee_id: _h(t.token) for t in prov.offline_trustees}
        self._centre_hash = {c: _h(v) for c, v in prov.centre_credentials.items()}
        self._commitments = dict(prov.share_commitments)
        self._offline_commitments = dict(prov.offline_commitments)
        self.manifest_hash = prov.manifest_hash
        self._time = time_service
        self._not_before = time_service.release_time
        self._offline_open_at = time_service.release_time - OFFLINE_LEAD_SECONDS
        self.threshold = threshold
        self.window = window_seconds
        self._clock = clock

        self._submitted: Dict[int, Dict[int, Share]] = {}
        self._offline_submitted: Dict[int, Dict[int, Share]] = {}
        self._open_at: Optional[float] = None
        self._close_at: Optional[float] = None
        self._online_live: bool = False
        self._closed = False
        self._lock = threading.RLock()
        self._log: List[dict] = []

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

    def _refresh(self) -> None:
        now = self._clock()
        if self._close_at is not None and not self._closed and now >= self._close_at:
            self._closed = True
            self._online_live = False
            self._submitted.clear()
            self._record("WINDOW_CLOSED")
        elif (
            self._open_at is not None
            and not self._closed
            and now >= self._open_at
            and not self._online_live
        ):
            self._online_live = True
            self._record("ONLINE_CENTER_LIVE", trigger="auto_timer")

    def status(self) -> dict:
        with self._lock:
            self._refresh()
            now = self._clock()
            offline_ready = len(self._offline_submitted) >= OFFLINE_NUM_TRUSTEES
            offline_window = now >= self._offline_open_at
            base = {
                "online_live": self._online_live,
                "offline_approvals": f"{len(self._offline_submitted)}/{OFFLINE_NUM_TRUSTEES}",
                "offline_ready": offline_ready and offline_window,
                "offline_opens_in": max(0, round(self._offline_open_at - now)),
            }
            if self._closed:
                return {"state": "CLOSED", **base}
            if self._open_at is None:
                return {"state": "AWAITING_APPROVALS",
                        "approvals": f"{len(self._submitted)}/{self.threshold}", **base}
            if now < self._open_at:
                return {"state": "APPROVED_WAITING_FOR_START",
                        "opens_in_seconds": round(self._open_at - now), **base}
            return {"state": "OPEN", "seconds_left": round(self._close_at - now), **base}

    def approve_online_live(self, auto: bool = False) -> dict:
        with self._lock:
            self._refresh()
            st = self.status()
            if st["state"] != "OPEN":
                raise AccessDenied(f"cannot go live while state is {st['state']}")
            if not self._online_live:
                self._online_live = True
                self._record("ONLINE_CENTER_LIVE", trigger="auto_timer" if auto else "manual_button")
            return self.status()

    def submit_approval(self, trustee_id: int, token: str, shares: Dict[int, Share],
                        reviewed_manifest: str) -> dict:
        with self._lock:
            self._refresh()
            expected = self._trustee_hash.get(trustee_id)
            if expected is None or not hmac.compare_digest(expected, _h(token)):
                self._record("APPROVAL_REJECTED", trustee=trustee_id, reason="bad credential")
                raise AccessDenied("invalid trustee credential")
            if self._closed:
                raise AccessDenied("release window already closed")
            if trustee_id in self._submitted:
                self._record("APPROVAL_DUPLICATE", trustee=trustee_id)
                return self.status()
            if not hmac.compare_digest(reviewed_manifest, self.manifest_hash):
                self._record("APPROVAL_REJECTED", trustee=trustee_id, reason="manifest mismatch")
                raise AccessDenied("approved paper set does not match the issued paper set")
            for cid in self._papers:
                sh = shares.get(cid)
                want = self._commitments.get((trustee_id, cid))
                if sh is None or want is None or not hmac.compare_digest(
                        want, _commit(trustee_id, cid, sh)):
                    self._record("APPROVAL_REJECTED", trustee=trustee_id, reason="invalid share", center=cid)
                    raise AccessDenied(f"invalid share for centre {cid}")

            self._submitted[trustee_id] = dict(shares)
            self._record("APPROVED", trustee=trustee_id, total=len(self._submitted))
            if self._open_at is None and len(self._submitted) >= self.threshold:
                self._open_at = max(self._clock(), self._not_before)
                self._close_at = self._open_at + self.window
                self._record("WINDOW_OPENED", opens_at=self._open_at, closes_at=self._close_at)
                self._refresh()
            return self.status()

    def submit_offline_approval(self, trustee_id: int, token: str, shares: Dict[int, Share]) -> dict:
        with self._lock:
            expected = self._offline_trustee_hash.get(trustee_id)
            if expected is None or not hmac.compare_digest(expected, _h(token)):
                self._record("OFFLINE_APPROVAL_REJECTED", trustee=trustee_id, reason="bad credential")
                raise AccessDenied("invalid offline trustee credential")
            if self._clock() < self._offline_open_at:
                raise TimeLockActive("offline window opens 1.5 hours before exam T")
            if trustee_id in self._offline_submitted:
                return self.status()
            for cid, (_, _, is_off) in self._papers.items():
                if not is_off:
                    continue
                sh = shares.get(cid)
                want = self._offline_commitments.get((trustee_id, cid))
                if sh is None or want is None or not hmac.compare_digest(
                        want, _commit(trustee_id, cid, sh)):
                    raise AccessDenied(f"invalid offline share for centre {cid}")
            self._offline_submitted[trustee_id] = dict(shares)
            self._record("OFFLINE_TRUSTEE_APPROVED", trustee=trustee_id,
                         total=len(self._offline_submitted))
            return self.status()

    def dispatch_offline_sets(self, center_id: int, bank_text: Dict[str, str]) -> dict:
        with self._lock:
            if center_id not in self._papers or not self._papers[center_id][2]:
                raise AccessDenied(f"centre {center_id} is not an offline centre (401-500)")
            if self._clock() < self._offline_open_at:
                raise TimeLockActive("offline dispatch allowed only within 1.5 hours before T")
            if len(self._offline_submitted) < OFFLINE_NUM_TRUSTEES:
                raise AccessDenied("requires both offline trustees (2/2) to approve first")

            code, paper_hash, _ = self._papers[center_id]
            raw_key = recover_secret([self._offline_submitted[t][center_id] for t in (1, 2)])
            key_b64 = base64.urlsafe_b64encode(raw_key).decode("ascii")
            payload = decrypt_paper_payload(code, key_b64)
            if hashlib.sha256(payload.encode("utf-8")).hexdigest() != paper_hash:
                raise AccessDenied("paper integrity check failed")
            obj = json.loads(payload)
            base_qs = list(obj["questions"])

            sets_out = []
            seeds = []
            for label in OFFLINE_SET_LABELS:
                seed_int = secrets.randbits(32)
                seeds.append(seed_int)
                jumbled = list(base_qs)
                random.Random(seed_int).shuffle(jumbled)
                set_payload = json.dumps({
                    "center_id": center_id,
                    "paper_id": f"{obj['paper_id']}-SET-{label}",
                    "set": label,
                    "questions": jumbled
                }, sort_keys=True)
                enc_set, set_key = encrypt_paper_payload(set_payload)
                sets_out.append({
                    "set": label,
                    "paper_id": f"{obj['paper_id']}-SET-{label}",
                    "question_count": len(jumbled),
                    "encrypted_set_code": enc_set,
                    "set_decryption_key": set_key,
                    "first_3_preview": [bank_text[q] for q in jumbled[:3]],
                })

            header = struct.pack(">H", center_id) + raw_key + struct.pack(">4I", *seeds)
            mac = hmac.new(_derive(raw_key, b"offline"), header, hashlib.sha256).digest()
            compact_payload = base64.urlsafe_b64encode(header + mac).decode("ascii")
            assert len(compact_payload.encode("ascii")) <= OFFLINE_MAX_PAYLOAD_BYTES

            self._record("OFFLINE_4SETS_DISPATCHED", center=center_id,
                         payload_bytes=len(compact_payload))
            return {
                "center_id": center_id,
                "paper_id": obj["paper_id"],
                "compact_release_payload": compact_payload,
                "payload_bytes": len(compact_payload),
                "sets": sets_out,
            }

    def access_paper(self, center_id: int, credential: str) -> dict:
        with self._lock:
            self._refresh()
            clean_cred = credential.strip().strip('"').strip("'")
            expected = self._centre_hash.get(center_id)
            if expected is None or not hmac.compare_digest(expected, _h(clean_cred)):
                self._record("ACCESS_DENIED", center=center_id, reason="bad credential")
                raise AccessDenied("invalid centre credential")
            state = self.status()["state"]
            if state != "OPEN":
                self._record("ACCESS_DENIED", center=center_id, reason=state)
                raise AccessDenied(f"paper not available: {state}")

            code, paper_hash, is_offline = self._papers[center_id]
            use = sorted(self._submitted)[: self.threshold]
            try:
                trustee_part = recover_secret([self._submitted[t][center_id] for t in use])
                key = _xor(trustee_part, self._time.release(center_id))
                key_b64 = base64.urlsafe_b64encode(key).decode("ascii")
                payload = decrypt_paper_payload(code, key_b64)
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
            return {
                "paper_id": obj["paper_id"],
                "is_offline": is_offline,
                "questions": obj["questions"],
                "seconds_left": round(self._close_at - self._clock()),
            }

    def student_access_paper(self, center_id: int, center_code: str, decryption_key: str) -> dict:
        with self._lock:
            self._refresh()
            st = self.status()
            if st["state"] == "AWAITING_APPROVALS":
                raise AccessDenied(f"Exam locked: waiting for trustee approvals ({st['approvals']})")
            if st["state"] == "APPROVED_WAITING_FOR_START":
                raise AccessDenied(f"Exam locked: opens in {st['opens_in_seconds']}s")
            if st["state"] == "CLOSED":
                raise AccessDenied("Exam access window has closed")
            if not self._online_live:
                raise AccessDenied("Exam is not live yet; wait for online centre approval")

            if center_id not in self._papers:
                raise AccessDenied("Invalid centre number (must be 1 to 500)")

            clean_code = center_code.strip().strip('"').strip("'")
            clean_key = decryption_key.strip().strip('"').strip("'")

            expected = self._centre_hash.get(center_id)
            if expected is None or not hmac.compare_digest(expected, _h(clean_code)):
                self._record("STUDENT_DENIED", center=center_id, reason="bad centre code")
                raise AccessDenied("Invalid Centre Code (check centre_credentials.csv)")

            code, paper_hash, _ = self._papers[center_id]
            try:
                payload = decrypt_paper_payload(code, clean_key)
                if hashlib.sha256(payload.encode("utf-8")).hexdigest() != paper_hash:
                    raise ValueError("hash mismatch")
            except Exception:
                self._record("STUDENT_DENIED", center=center_id, reason="bad decryption key")
                raise AccessDenied("Invalid Decryption Key (check decryption_keys.csv)")

            obj = json.loads(payload)
            self._record("STUDENT_ACCESS_GRANTED", center=center_id)
            return {
                "paper_id": obj["paper_id"],
                "questions": obj["questions"],
                "seconds_left": round(self._close_at - self._clock()),
            }


# ------------------------------------------------------------------ export
def export_all(papers: List[ExamPaper], prov: Provisioning, out_dir: str = "output") -> None:
    os.makedirs(out_dir, exist_ok=True)
    ordered = sorted(papers, key=lambda p: p.center_id)

    with open(os.path.join(out_dir, "encrypted_papers.json"), "w", encoding="utf-8") as f:
        json.dump({
            "manifest_hash": prov.manifest_hash,
            "papers": [{"center_id": p.center_id, "paper_id": p.paper_id,
                        "is_offline": p.is_offline, "paper_hash": p.paper_hash,
                        "encrypted_code": p.encrypted_code} for p in ordered]
        }, f, indent=2)

    with open(os.path.join(out_dir, "decryption_keys.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["center_id", "paper_id", "mode", "decryption_key"])
        for p in ordered:
            w.writerow([p.center_id, p.paper_id, "OFFLINE" if p.is_offline else "ONLINE", p.decryption_key])

    for t in prov.trustees:
        with open(os.path.join(out_dir, f"trustee_{t.trustee_id}.json"), "w", encoding="utf-8") as f:
            json.dump({"trustee_id": t.trustee_id, "token": t.token,
                       "shares": {str(c): [x, format(y, "x")] for c, (x, y) in t.shares.items()}}, f)

    for ot in prov.offline_trustees:
        with open(os.path.join(out_dir, f"offline_trustee_{ot.trustee_id}.json"), "w", encoding="utf-8") as f:
            json.dump({"trustee_id": ot.trustee_id, "role": "offline", "token": ot.token,
                       "shares": {str(c): [x, format(y, "x")] for c, (x, y) in ot.shares.items()}}, f)

    with open(os.path.join(out_dir, "centre_credentials.csv"), "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["center_id", "mode", "credential"])
        for c in sorted(prov.centre_credentials):
            w.writerow([c, "OFFLINE" if c >= OFFLINE_CENTER_START else "ONLINE", prov.centre_credentials[c]])


# =====================================================================
# PART 3 - JSON-lines worker for Node.js server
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
    public = [{"center_id": p.center_id, "paper_id": p.paper_id,
               "is_offline": p.is_offline, "paper_hash": p.paper_hash}
              for p in sorted(papers, key=lambda p: p.center_id)]

    def handle(op: str, d: dict):
        if op == "status":
            return {"status": ctl.status(), "threshold": APPROVAL_THRESHOLD, "papers": len(public),
                    "manifest_hash": ctl.manifest_hash, "release_time": ts.release_time,
                    "window_minutes": ACCESS_WINDOW_SECONDS // 60}
        if op == "papers":
            return {"papers": public}
        if op == "log":
            return {"intact": ctl.verify_log(), "events": ctl.log[-15:][::-1]}
        if op == "approve":
            shares = {int(c): (int(x), int(y, 16)) for c, (x, y) in d["shares"].items()}
            return ctl.submit_approval(int(d["trustee_id"]), str(d["token"]), shares, str(d["manifest"]))
        if op == "go_live":
            return ctl.approve_online_live(auto=bool(d.get("auto", False)))
        if op == "access":
            r = ctl.access_paper(int(d["center_id"]), str(d["credential"]))
            r["questions"] = [{"text": text[q]} for q in r["questions"]]
            return r
        if op == "student_access":
            r = ctl.student_access_paper(
                int(d["center_id"]), str(d["center_code"]), str(d["decryption_key"])
            )
            r["questions"] = [{"text": text[q]} for q in r["questions"]]
            return r
        if op == "offline_approve":
            shares = {int(c): (int(x), int(y, 16)) for c, (x, y) in d["shares"].items()}
            return ctl.submit_offline_approval(int(d["trustee_id"]), str(d["token"]), shares)
        if op == "offline_dispatch":
            return ctl.dispatch_offline_sets(int(d["center_id"]), text)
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
        bank = generate_question_bank()
        papers = GhostPaperGenerator(bank).generate_all_papers()
        print("Audit passed:", json.dumps(audit_papers(papers, bank)))