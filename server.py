import hashlib
import json
import random
from collections import Counter, defaultdict
from dataclasses import asdict, dataclass
from typing import Dict, List, Set, Tuple


# ==========================================
# 1. DATA MODELS
# ==========================================
@dataclass(frozen=True)
class Question:
    q_id: str
    topic_id: int  # 0 to 9
    setter_id: int  # 0 to 39
    difficulty: int  # 1 (Easy), 2 (Medium), 3 (Hard)
    text: str


@dataclass
class ExamPaper:
    center_id: int
    paper_id: str
    question_ids: List[str]
    total_difficulty: int
    setter_distribution: Dict[int, int]
    paper_hash: str  # Foundation for Part D (Merkle Tree)


# ==========================================
# 2. QUESTION BANK GENERATOR (3,000 Questions)
# ==========================================
def generate_question_bank(seed: int = 42) -> List[Question]:
    """Generates 3,000 questions across 10 topics and 40 setters.

    - 300 questions per topic
    - 75 questions per setter
    - Balanced difficulty distribution (100 Easy, 100 Medium, 100 Hard per
      topic)
    """
    rng = random.Random(seed)
    questions: List[Question] = []

    # Create a pool of setter assignments: 40 setters * 75 questions = 3,000
    setter_pool = [setter_id for setter_id in range(40) for _ in range(75)]
    rng.shuffle(setter_pool)

    idx = 0
    for topic_id in range(10):
        # Ensure each topic has 100 Easy (1), 100 Medium (2), 100 Hard (3)
        difficulties = [1] * 100 + [2] * 100 + [3] * 100
        rng.shuffle(difficulties)

        for q_num in range(300):
            q_id = f"T{topic_id:02d}-Q{q_num:03d}"
            setter_id = setter_pool[idx]
            diff = difficulties[q_num]
            text = (
                f"Sample question {q_id} [Topic {topic_id}, Setter"
                f" {setter_id}, Diff {diff}]"
            )

            questions.append(Question(q_id, topic_id, setter_id, diff, text))
            idx += 1

    return questions


# ==========================================
# 3. ADAPTIVE PAPER GENERATOR
# ==========================================
class GhostPaperGenerator:

    def __init__(
        self,
        question_bank: List[Question],
        num_centers: int = 500,
        max_per_setter: int = 6,
        max_jaccard_similarity: float = 0.25,
        seed: int = 2026,
    ):
        self.bank = question_bank
        self.num_centers = num_centers
        self.max_per_setter = max_per_setter
        self.max_jaccard = max_jaccard_similarity
        self.rng = random.Random(seed)

        # Index questions by (topic_id, difficulty) for O(1) lookup
        self.by_topic_diff: Dict[Tuple[int, int], List[Question]] = defaultdict(
            list
        )
        for q in self.bank:
            self.by_topic_diff[(q.topic_id, q.difficulty)].append(q)

        # Track global usage of each question to distribute exposure evenly
        self.usage_counts: Counter = Counter()

    def _jaccard_similarity(self, set_a: Set[str], set_b: Set[str]) -> float:
        intersection = len(set_a & set_b)
        union = len(set_a | set_b)
        return intersection / union if union else 0.0

    def _try_build_single_paper(
        self, center_id: int, existing_sets: List[Set[str]]
    ) -> ExamPaper:
        """Constructs a single 90-question paper:

        - 9 questions per topic (3 Easy, 3 Medium, 3 Hard -> Total Difficulty =
        180)
        - Max 6 questions from any single setter
        - Unique fingerprint (bounded Jaccard overlap with all prior papers)
        """
        for _attempt in range(500):  # Backtracking retry loop
            selected_questions: List[Question] = []
            setter_counts: Counter = Counter()
            possible = True

            # Randomize topic order per paper to avoid systematic bias
            topics = list(range(10))
            self.rng.shuffle(topics)

            for topic_id in topics:
                # Require exactly 3 Easy, 3 Medium, 3 Hard per topic
                for diff in (1, 2, 3):
                    candidates = [
                        q
                        for q in self.by_topic_diff[(topic_id, diff)]
                        if setter_counts[q.setter_id] < self.max_per_setter
                    ]

                    if len(candidates) < 3:
                        possible = False
                        break

                    # Weight selection inversely by global usage so all 3,000 questions get used
                    weights = [
                        1.0 / (1 + self.usage_counts[q.q_id])
                        for q in candidates
                    ]

                    chosen_for_diff: List[Question] = []
                    temp_candidates = list(candidates)
                    temp_weights = list(weights)

                    for _ in range(3):
                        # Filter out candidates whose setter just hit the cap
                        valid_indices = [
                            i
                            for i, q in enumerate(temp_candidates)
                            if setter_counts[q.setter_id] < self.max_per_setter
                        ]
                        if not valid_indices:
                            possible = False
                            break

                        valid_cands = [
                            temp_candidates[i] for i in valid_indices
                        ]
                        valid_w = [temp_weights[i] for i in valid_indices]

                        pick = self.rng.choices(
                            valid_cands, weights=valid_w, k=1
                        )[0]
                        chosen_for_diff.append(pick)
                        setter_counts[pick.setter_id] += 1

                        # Remove picked question so it's not duplicated in the same paper
                        rem_idx = temp_candidates.index(pick)
                        temp_candidates.pop(rem_idx)
                        temp_weights.pop(rem_idx)

                    if not possible:
                        break
                    selected_questions.extend(chosen_for_diff)

                if not possible:
                    break

            if not possible or len(selected_questions) != 90:
                continue

            # Check Fingerprint Uniqueness against existing papers
            q_id_set = {q.q_id for q in selected_questions}
            if any(
                self._jaccard_similarity(q_id_set, prev_set) > self.max_jaccard
                for prev_set in existing_sets
            ):
                continue

            # Sort questions deterministically by Topic then ID for clean layout
            selected_questions.sort(key=lambda q: (q.topic_id, q.q_id))
            ordered_ids = [q.q_id for q in selected_questions]

            # Update global usage stats
            for q_id in ordered_ids:
                self.usage_counts[q_id] += 1

            # Create canonical SHA-256 hash of the paper (used later in Part D)
            canonical_payload = json.dumps(
                {"center_id": center_id, "questions": ordered_ids},
                sort_keys=True,
            )
            paper_hash = hashlib.sha256(
                canonical_payload.encode("utf-8")
            ).hexdigest()

            return ExamPaper(
                center_id=center_id,
                paper_id=f"PAPER-{center_id:03d}",
                question_ids=ordered_ids,
                total_difficulty=sum(q.difficulty for q in selected_questions),
                setter_distribution=dict(sorted(setter_counts.items())),
                paper_hash=paper_hash,
            )

        raise RuntimeError(
            f"Failed to generate valid paper for Center {center_id} within retry"
            " limit."
        )

    def generate_all_papers(self) -> List[ExamPaper]:
        papers: List[ExamPaper] = []
        existing_sets: List[Set[str]] = []

        for center_id in range(1, self.num_centers + 1):
            paper = self._try_build_single_paper(center_id, existing_sets)
            papers.append(paper)
            existing_sets.append(set(paper.question_ids))

        return papers


# ==========================================
# 4. INDEPENDENT CONSTRAINT AUDITOR
# ==========================================
def audit_papers(papers: List[ExamPaper], bank: List[Question]) -> dict:
    """Verifies every constraint required by Step 4 & Step 5 Part A."""
    q_lookup = {q.q_id: q for q in bank}
    assert len(papers) == 500, f"Expected 500 papers, got {len(papers)}"

    all_hashes = set()
    all_question_sets = []
    global_question_usage = Counter()

    for p in papers:
        assert len(p.question_ids) == 90, f"{p.paper_id}: Expected 90 questions"
        assert (
            len(set(p.question_ids)) == 90
        ), f"{p.paper_id}: Duplicate questions found"
        assert (
            p.total_difficulty == 180
        ), f"{p.paper_id}: Unbalanced difficulty {p.total_difficulty}"
        assert (
            p.paper_hash not in all_hashes
        ), f"{p.paper_id}: Duplicate paper hash"
        all_hashes.add(p.paper_hash)

        topic_counts = Counter()
        setter_counts = Counter()

        for q_id in p.question_ids:
            q = q_lookup[q_id]
            topic_counts[q.topic_id] += 1
            setter_counts[q.setter_id] += 1
            global_question_usage[q_id] += 1

        # Verify 9 questions per topic across all 10 topics
        assert len(topic_counts) == 10 and all(
            c == 9 for c in topic_counts.values()
        ), f"{p.paper_id}: Topic constraint violated: {topic_counts}"

        # Verify max 6 questions per setter
        max_setter = max(setter_counts.values())
        assert (
            max_setter <= 6
        ), f"{p.paper_id}: Setter cap violated (max={max_setter})"

        all_question_sets.append(set(p.question_ids))