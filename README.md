# 🚀 SmartFlow — Production-Grade Multi-Agent Smart Task Manager

SmartFlow is an autonomous, local-first multi-agent system designed to prioritize, validate, and schedule daily tasks from natural language inputs. 

Built as a capstone project for the **Kaggle 5-Day AI Agents Vibe Coding Course**, this system is designed to run with **zero external API dependencies, zero datasets, and zero pip installations** — using only Python's standard library. It showcases how structured agentic patterns can solve complex, capacity-constrained scheduling problems locally and securely.

---

## 🏗️ Architecture Design (ADK Layout)

SmartFlow is structured around three core architectural pillars:

```
Raw Input ──> SecurityGuardrail ──> TaskParserAgent ──> PriorityRankerAgent ──> SchedulerAgent ──> ScheduledTask
                   │
                   └── [Threat Detected] ──> BLOCKED
```

### Pillar 1: Security Guardrail (`SecurityGuardrail`)
An input sanitization layer that scans incoming natural language strings using compiled regular expression patterns. It blocks adversarial prompt injections, including:
* Instruction overrides ("ignore previous instructions")
* Privilege escalation ("system override")
* Policy circumvention ("bypass check")
* Admin role impersonation ("act as admin")

### Pillar 2: MCP Context Server (`SmartFlowContextServer`)
A mock Model Context Protocol (MCP) server that hosts and serves policy configurations dynamically to the agent fleet. This decouples business logic from agent code, serving:
* Priority scoring weights (`urgency`, `importance`, `effort`)
* Urgency detection keywords
* Time slot capacity limits and preferred targets
* Effort-level keyword scores

### Pillar 3: Specialized Cooperating Agents (ADK Layout)
* **Agent 1: TaskParserAgent**: Performs light NLP keyword extraction to determine effort levels, urgency signals, and tag categories (`code`, `meeting`, `email`, `report`, `review`).
* **Agent 2: PriorityRankerAgent**: Computes a weighted scoring equation:
  $$\text{Score} = (\text{Urgency} \times 0.45) + (\text{Importance} \times 0.35) - (\text{Effort} \times 0.20)$$
  Classifies tasks into priority tiers: `CRITICAL`, `HIGH`, `MEDIUM`, or `LOW`.
* **Agent 3: SchedulerAgent**: Places tasks into 5 daily time blocks based on tier preferences while respecting strict capacity limits, falling back to overflow blocks (`wrap_up`) when preferred slots are full.

---

## 🔒 Security & Best Practices (API Keys)

Although this core project runs **completely locally** without external API keys, it is built to support extension to LLM providers (e.g. Gemini, OpenAI) securely. 

To keep credentials secure:
1. All API keys and environment variables must be stored in a local `.env` file.
2. The `.env` file is added to `.gitignore` so it is **never committed to your public Git repository**.
3. A template file `.env.example` is provided to show the required format without exposing secrets.

---

## 📁 Repository Structure

* `smartflow-multi-agent-task-manager.ipynb`: Complete Kaggle Capstone Notebook.
* `generate_submission.py`: Local python execution pipeline generating the competition CSV format.
* `validate.py`: Notebook health checker.
* `.env.example`: Configuration template for future API expansion.
* `.gitignore`: Rules to exclude keys, caches, and build outputs from git tracking.

---

## 🚀 Getting Started

### 1. Clone the repository
```bash
git clone https://github.com/YOUR_USERNAME/smartflow-capstone.git
cd smartflow-capstone
```

### 2. Configure Environment (Optional extension)
Copy the example environment configuration to create your local variables:
```bash
cp .env.example .env
```
Open `.env` in your editor and add any API keys if you expand the code.

### 3. Run the local pipeline
To execute the pipeline across the test suite (Normal Workday, Overloaded Schedule, and Adversarial Injections) and generate `submission.csv`:
```bash
python generate_submission.py
```

---

*Built for the Kaggle 5-Day AI Agents Capstone 2026 by KARUNA KARAN.*
