const API = "http://127.0.0.1:5000/api";

let generatedPapers = [];

// Display status messages
function showStatus(elementId, message, error = false) {
  const element = document.getElementById(elementId);

  element.style.display = "block";
  element.textContent = message;
  element.className = error ? "status error" : "status";
}

// Generate question papers
async function generatePapers() {
  const button = document.getElementById("generateBtn");

  const centres = Number(document.getElementById("centres").value);
  const jaccard = Number(document.getElementById("jaccard").value);

  const secureRandom = document.getElementById("randomMode").value === "true";

  if (!Number.isInteger(centres) || centres < 1 || centres > 500) {
    showStatus("generationStatus", "Invalid number of centres.", true);
    return;
  }

  if (!Number.isFinite(jaccard) || jaccard < 0 || jaccard > 1) {
    showStatus("generationStatus", "Invalid Jaccard threshold.", true);
    return;
  }

  button.disabled = true;
  button.textContent = "Generating...";

  showStatus("generationStatus", "Generating question papers...");

  try {
    const response = await fetch(`${API}/generate`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        num_centers: centres,
        max_jaccard_similarity: jaccard,
        secure_random: secureRandom,
      }),
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Generation failed");
    }

    generatedPapers = data.papers || [];

    showStatus(
      "generationStatus",
      `Successfully generated ${data.total_papers} papers!`,
    );

    displayPapers(generatedPapers);
  } catch (error) {
    showStatus("generationStatus", error.message, true);
  } finally {
    button.disabled = false;
    button.textContent = "Generate Question Papers";
  }
}

// Display generated papers
function displayPapers(papers) {
  const table = document.getElementById("paperTable");

  if (!papers.length) {
    table.innerHTML = `
            <tr>
                <td colspan="5">No papers available.</td>
            </tr>
        `;
    return;
  }

  table.innerHTML = papers
    .map(
      (paper) => `
        <tr>
            <td>${paper.center_id}</td>
            <td>${escapeHTML(paper.paper_id)}</td>
            <td>${paper.question_count}</td>
            <td>${paper.total_difficulty}</td>
            <td><span class="tag">Encrypted</span></td>
        </tr>
    `,
    )
    .join("");
}

// Prevent HTML injection
function escapeHTML(value) {
  return String(value).replace(
    /[&<>"']/g,
    (char) =>
      ({
        "&": "&amp;",
        "<": "&lt;",
        ">": "&gt;",
        '"': "&quot;",
        "'": "&#39;",
      })[char],
  );
}

// Run security audit
async function runAudit() {
  const result = document.getElementById("auditResults");

  result.textContent = "Running security audit...";

  try {
    const response = await fetch(`${API}/audit`, {
      method: "POST",
    });

    const data = await response.json();

    if (!response.ok) {
      throw new Error(data.error || "Audit failed");
    }

    result.textContent = `
Papers generated: ${data.papers}
Maximum setter usage: ${data.max_per_setter}
Maximum Jaccard similarity: ${data.max_pairwise_jaccard}
Unique questions used: ${data.unique_questions_used}
Question usage: ${data.question_usage_min_max}
Score spread: ${JSON.stringify(data.score_spread)}

AUDIT PASSED
        `;
  } catch (error) {
    result.textContent = "Audit failed: " + error.message;
  }
}

// Export encrypted papers
async function exportPapers() {
  try {
    const response = await fetch(`${API}/export`);

    if (!response.ok) {
      throw new Error("Unable to export papers");
    }

    const blob = await response.blob();

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");
    link.href = url;
    link.download = "encrypted_papers.json";

    document.body.appendChild(link);
    link.click();
    link.remove();

    URL.revokeObjectURL(url);

    showStatus("exportStatus", "Encrypted papers downloaded!");
  } catch (error) {
    showStatus("exportStatus", error.message, true);
  }
}
