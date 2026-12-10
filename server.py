import hashlib
import json
import random
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List, Set, Tuple


@dataclass(frozen=True)
class Question:
    q_id: str
    topic_id: int
    setter_id: int
    difficulty: int
    text: str


@dataclass
class ExamPaper:
    center_id: int
    paper_id: str
    question_ids: List[str]
    total_difficulty: int
    setter_distribution: Dict[int, int]
    paper_hash: str


def generate_question_bank(seed: int = 42) -> List[Question]:
    rng = random.Random(seed)
    questions: List[Question] = []

    # 40 setters * 75 questions each = 3,000 questions
    setter_pool = [setter_id for setter_id in range(40) for _ in range(75)]
    rng.shuffle(setter_pool)

    idx = 0
    for topic_id in range(10):
        # 100 Easy (1), 100 Medium (2), 100 Hard (3) per topic
        difficulties = [1] * 100 + [2] * 100 + [3] * 100
        rng.shuffle(difficulties)

        for q_num in range(300):
            q_id = f"T{topic_id:02d}-Q{q_num:03d}"
            setter_id = setter_pool[idx]
            diff = difficulties[q_num]
            text = (
                f"Question {q_id} | Topic {topic_id} | Setter {setter_id} | Diff"
                f" {diff}"
            )
            questions.append(Question(q_id, topic_id, setter_id, diff, text))
            idx += 1

    return questions


class GhostPaperGenerator:

    def __init__(
        self,
        question_bank: List[Question],
        num_centers: int = 500,
        max_per_setter: int = 6,
        max_jaccard_similarity: float = 0.20,
        seed: int = 2026,
    ):
        self.bank = question_bank
        self.num_centers = num_centers
        self.max_per_setter = max_per_setter
        self.max_jaccard = max_jaccard_similarity
        self.rng = random.Random(seed)

        self.by_topic_diff: Dict[Tuple[int, int], List[Question]] = defaultdict(
            list
        )
        for q in self.bank:
            self.by_topic_diff[(q.topic_id, q.difficulty)].append(q)

        self.usage_counts: Counter = Counter()

    def _jaccard_similarity(self, set_a: Set[str], set_b: Set[str]) -> float:
        intersection = len(set_a & set_b)
        union = len(set_a | set_b)
        return intersection / union if union else 0.0

    def _try_build_single_paper(
        self, center_id: int, existing_sets: List[Set[str]]
    ) -> ExamPaper:
        for _attempt in range(500):
            selected_questions: List[Question] = []
            setter_counts: Counter = Counter()
            possible = True

            topics = list(range(10))
            self.rng.shuffle(topics)

            for topic_id in topics:
                for diff in (1, 2, 3):
                    candidates = [
                        q
                        for q in self.by_topic_diff[(topic_id, diff)]
                        if setter_counts[q.setter_id] < self.max_per_setter
                    ]
                    if len(candidates) < 3:
                        possible = False
                        break

                    weights = [
                        1.0 / (1 + self.usage_counts[q.q_id])
                        for q in candidates
                    ]
                    chosen_for_diff: List[Question] = []
                    temp_candidates = list(candidates)
                    temp_weights = list(weights)

                    for _ in range(3):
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

            q_id_set = {q.q_id for q in selected_questions}
            if any(
                self._jaccard_similarity(q_id_set, prev_set) > self.max_jaccard
                for prev_set in existing_sets
            ):
                continue

            selected_questions.sort(key=lambda q: (q.topic_id, q.q_id))
            ordered_ids = [q.q_id for q in selected_questions]

            for q_id in ordered_ids:
                self.usage_counts[q_id] += 1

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
            f"Failed to generate valid paper for Center {center_id}"
        )

    def generate_all_papers(self) -> List[ExamPaper]:
        papers: List[ExamPaper] = []
        existing_sets: List[Set[str]] = []

        for center_id in range(1, self.num_centers + 1):
            paper = self._try_build_single_paper(center_id, existing_sets)
            papers.append(paper)
            existing_sets.append(set(paper.question_ids))

        return papers


def audit_papers(papers: List[ExamPaper], bank: List[Question]) -> dict:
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

        assert len(topic_counts) == 10 and all(
            c == 9 for c in topic_counts.values()
        ), f"{p.paper_id}: Topic constraint violated"

        max_setter = max(setter_counts.values())
        assert (
            max_setter <= 6
        ), f"{p.paper_id}: Setter cap violated (max={max_setter})"

        all_question_sets.append(set(p.question_ids))

    max_overlap = 0
    min_overlap = 90
    total_overlap = 0
    pairs = 0

    for i in range(len(all_question_sets)):
        for j in range(i + 1, len(all_question_sets)):
            ov = len(all_question_sets[i] & all_question_sets[j])
            max_overlap = max(max_overlap, ov)
            min_overlap = min(min_overlap, ov)
            total_overlap += ov
            pairs += 1

    return {
        "status": "PASSED ALL CONSTRAINTS",
        "total_papers": len(papers),
        "questions_per_paper": 90,
        "difficulty_per_paper": 180,
        "bank_coverage": (
            f"{len(global_question_usage)} / {len(bank)} questions used"
        ),
        "min_question_usage": min(global_question_usage.values()),
        "max_question_usage": max(global_question_usage.values()),
        "pairwise_overlap_min": min_overlap,
        "pairwise_overlap_avg": round(total_overlap / pairs, 2),
        "pairwise_overlap_max": max_overlap,
    }


def main():
    print("=" * 60)
    print("GHOST PAPER - PART A: ADAPTIVE PAPER GENERATOR")
    print("=" * 60)

    print("[1/4] Initializing 3,000-question bank...")
    bank = generate_question_bank(seed=42)
    print(f"      -> Created {len(bank)} questions (10 topics x 300).\n")

    print("[2/4] Generating 500 unique, constraint-balanced papers...")
    generator = GhostPaperGenerator(
        question_bank=bank,
        num_centers=500,
        max_per_setter=6,
        max_jaccard_similarity=0.20,
        seed=2026,
    )
    papers = generator.generate_all_papers()
    print(f"      -> Generated {len(papers)} papers.\n")

    print("[3/4] Running independent constraint audit...")
    audit_report = audit_papers(papers, bank)
    print(json.dumps(audit_report, indent=2))
    print()

    sample = papers[0]
    print("[4/4] Sample Output Inspection (Center 1):")
    print(f"      Paper ID         : {sample.paper_id}")
    print(f"      Paper SHA-256    : {sample.paper_hash}")
    print(f"      Total Difficulty : {sample.total_difficulty} (Exact target)")
    print(
        "      Max Setter Share :"
        f" {max(sample.setter_distribution.values())} questions (Limit: 6)"
    )


if __name__ == "__main__":
    main()