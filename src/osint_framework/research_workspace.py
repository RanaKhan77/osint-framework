"""Research workspace views layered over the existing desktop and case engine."""

import json

from PySide6.QtCore import Qt
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QFileDialog,
    QFormLayout,
    QGridLayout,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QPlainTextEdit,
    QPushButton,
    QSplitter,
    QTextBrowser,
    QVBoxLayout,
    QWidget,
)

from .assessment import Answer, assessment_markdown, review_case, save_answer
from .desktop import PhoneWindow, label
from .planning import PLAYBOOKS, ResearchIntent, format_research_plan, plan_research
from .workflow import make_context


class ResearchWorkspace:
    """View mixin: retains one worker, one case store, and one collection implementation."""

    def _home_tab(self):
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        layout.setContentsMargins(28, 22, 28, 22)
        layout.addWidget(label("What would you like to establish?", "title"))
        layout.addWidget(label("Start with a question. Preview the available sources. Review the evidence behind every connection.", "muted"))
        layout.addSpacing(18)
        self.command_input = QLineEdit()
        self.command_input.setMaxLength(800)
        self.command_input.setPlaceholderText('Research example.org public web presence, or Research "Wikimedia Foundation" publications')
        command_row = QHBoxLayout()
        command_row.addWidget(self.command_input, 1)
        command = QPushButton("Preview / ask")
        command.clicked.connect(self._command)
        self.command_input.returnPressed.connect(self._command)
        command_row.addWidget(command)
        layout.addLayout(command_row)
        for title, description, handler in (
            ("Start guided research", "Public sources, explicit coverage gaps, and a bounded research plan.", self._start_guided),
            ("Open research desk", "Cited assistance, notebook, contradictions, source catalogue and search vocabulary.", self._open_research_desk),
            ("Explore an offline demonstration", "An invented example with evidence and connections. No provider requests or accounts.", self._demo),
            ("Review a local document or export", "Bring an authorized file into a saved case and inspect its evidence.", self._start_import),
            ("Local archives and media", "Read or replay saved archives, inspect images, and extract video scene frames.", self._open_local_tools),
            ("Configure sources", "See no-account sources, optional credentials, dependencies, and recent failures.", lambda: self.tabs.setCurrentIndex(2)),
        ):
            button = QPushButton(title)
            button.setMinimumHeight(44)
            button.clicked.connect(handler)
            layout.addWidget(button)
            layout.addWidget(label(description, "muted"))
            layout.addSpacing(10)
        layout.addStretch()
        layout.addWidget(label("A connection is a research lead. Open its evidence before drawing a conclusion.\n"
                               "Phone-format checks do not identify subscribers or search social platforms.", "muted"))
        return root

    def _open_research_desk(self, _checked=False):
        from .research_desk import open_desk
        open_desk(self)

    def _open_local_tools(self, _checked=False):
        from .local_tools import LocalToolsDialog
        LocalToolsDialog(self).exec()

    def _command(self):
        def execute():
            text = self.command_input.text().strip()
            if text.casefold().startswith(("plan ", "research ", "investigate ", "find ", "compare ")):
                from .command_planner import interpret_command
                result = interpret_command(text, state=self.state_dir, secrets=self.secrets)
                context = result["context"]
                self.query_input.setText(context["query"])
                self.type_combo.setCurrentText(context["input_type"])
                self.question_input.setText(result["intent"]["question"])
                self.playbook_combo.setCurrentIndex(self.playbook_combo.findData(result["intent"]["playbook"]))
                for key, checkbox in self.topic_checks.items():
                    checkbox.setChecked(key in result["intent"]["additional_playbooks"])
                self.search_terms_input.clear()
                self.languages_input.setText(",".join(context["search_languages"]))
                self.profile_combo.setCurrentIndex(self.profile_combo.findData("quick"))
                self.max_pages.setValue(context["max_pages"])
                self.max_requests.setValue(context["max_requests"])
                self.hosts_input.clear()
                self.terms_input.clear()
                self.pages_input.clear()
                self.authorized_check.setChecked(False)
                self._start_guided()
                self.preview_toggle.setChecked(True)
                self._refresh_coverage()
                self.message.setText("No collection started. Review the interpreted plan and scope before running.")
            else:
                if not self.case_combo.currentData():
                    raise ValueError("Select a case before asking about its evidence, or use: plan example.org | question")
                from .research_desk import open_desk
                open_desk(self, text)
        self._guard(execute)

    def _start_guided(self):
        self.mode_combo.setCurrentIndex(self.mode_combo.findData("research"))
        self.tabs.setCurrentIndex(0)
        self.query_input.setFocus()

    def _start_import(self):
        self.mode_combo.setCurrentIndex(self.mode_combo.findData("document"))
        self.tabs.setCurrentIndex(0)

    def _research_controls(self, layout):
        layout.addWidget(label("1 · Define the question", "eyebrow"))
        self.question_input = QLineEdit()
        self.question_input.setPlaceholderText("What should the evidence help establish? Optional; a general question is supplied.")
        self.question_input.setMaxLength(500)
        self.question_input.setAccessibleName("Research question")
        layout.addWidget(self.question_input)
        choices = QHBoxLayout()
        self.playbook_combo, self.profile_combo = QComboBox(), QComboBox()
        for key, (title, _) in PLAYBOOKS.items():
            self.playbook_combo.addItem(title, key)
        self.playbook_combo.setCurrentIndex(self.playbook_combo.findData("overview"))
        self.profile_combo.addItem("No-account sources", "quick")
        self.profile_combo.addItem("All configured sources", "broad")
        choices.addWidget(self.playbook_combo, 2)
        choices.addWidget(self.profile_combo, 1)
        layout.addLayout(choices)
        self.expansion_toggle = QPushButton("Additional topics and search terms (optional)")
        self.expansion_toggle.setCheckable(True)
        layout.addWidget(self.expansion_toggle)
        expansion = QWidget()
        expansion_layout = QVBoxLayout(expansion)
        expansion_layout.setContentsMargins(0, 0, 0, 0)
        topics = QGridLayout()
        self.topic_checks = {}
        for index, (key, (title, _)) in enumerate(PLAYBOOKS.items()):
            checkbox = QCheckBox(title)
            checkbox.setAccessibleName("Add topic: " + title)
            self.topic_checks[key] = checkbox
            topics.addWidget(checkbox, index // 2, index % 2)
        expansion_layout.addLayout(topics)
        self.search_terms_input = QLineEdit()
        self.search_terms_input.setMaxLength(304)
        self.search_terms_input.setAccessibleName("Reviewed additional search terms")
        self.search_terms_input.setPlaceholderText("annual report; partnership; वार्षिक रिपोर्ट")
        expansion_layout.addWidget(label("Up to 3 terms, separated by semicolons. Wikipedia and Crossref use these exact terms.", "muted"))
        expansion_layout.addWidget(self.search_terms_input)
        self.languages_input = QLineEdit("en")
        self.languages_input.setMaxLength(20)
        self.languages_input.setPlaceholderText("Wikipedia languages: en,hi,es,fr")
        self.languages_input.setAccessibleName("Wikipedia search languages")
        expansion_layout.addWidget(label("Wikipedia editions (en, hi, es, fr). Terms are not automatically translated.", "muted"))
        expansion_layout.addWidget(self.languages_input)
        layout.addWidget(expansion)
        expansion.setVisible(False)
        self.expansion_toggle.toggled.connect(expansion.setVisible)
        layout.addWidget(label("2 · Choose the subject and purpose", "eyebrow"))

    def _intent(self):
        return ResearchIntent(question=self.question_input.text().strip() or ResearchIntent().question,
                              playbook=self.playbook_combo.currentData(), profile=self.profile_combo.currentData(),
                              additional_playbooks=[key for key, box in self.topic_checks.items()
                                                    if box.isChecked() and key != self.playbook_combo.currentData()])

    def _preview_context(self):
        return make_context(self.query_input.text(), self.type_combo.currentText(), "Local research preview", True,
            region=self.region_input.text() or None,
            allowed_hosts=[x.strip() for x in self.hosts_input.text().split(",") if x.strip()],
            terms_url=self.terms_input.text().strip() or None,
            seed_urls=[x.strip() for x in self.pages_input.text().split(",") if x.strip()],
            max_pages=self.max_pages.value(), max_requests=self.max_requests.value(),
            search_languages=[v.strip() for v in self.languages_input.text().split(",") if v.strip()],
            search_terms=[v.strip() for v in self.search_terms_input.text().split(";") if v.strip()])

    def _refresh_coverage(self, *_):
        if not hasattr(self, "coverage_label"):
            return
        if not self.query_input.text().strip():
            self.coverage_label.setText("Paste an identifier to preview source coverage. Planning makes no network requests.")
            self.research_preview.clear()
            return
        try:
            context = self._preview_context()
            plan = plan_research(context, self._intent(), state=self.state_dir, secrets=self.secrets)
            mode = self.mode_combo.currentData()
            if mode in {"document", "import"}:
                self.coverage_label.setText("Local file workflow. No online sources will be queried.")
            elif mode == "collection":
                names = {self.source_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.source_list.count())
                         if self.source_list.item(i).checkState() == Qt.CheckState.Checked}
                self.coverage_label.setText(f"Manual selection: {len(names)} sources. Review their requirements in Advanced."
                    + (" Offline numbering checks only; no internet search." if names == {"phone_local"} else ""))
            else:
                self.coverage_label.setText(f"{len(plan['online_sources'])} online sources ready · "
                    f"{len(plan['selected']) - len(plan['online_sources'])} local checks · {context.max_requests} request limit. "
                    + ("No online discovery will run." if not plan["online_sources"] else "Readiness does not guarantee provider access."))
            self.research_preview.setPlainText(format_research_plan(plan))
        except ValueError as exc:
            self.coverage_label.setText("Plan needs attention: " + str(exc)[:500])
            self.research_preview.clear()

    def _activity_event(self, event):
        key = (event["run_id"], event["source"])
        self._activity[key] = event
        names = {"queued": "Waiting", "running": "Collecting", "ok": "Evidence returned", "empty": "No matches returned",
                 "skipped": "Not collected", "rate_limited": "Provider cooldown", "cancelled": "Stopped", "error": "Source failed"}
        rows = list(self._activity.values())
        PhoneWindow._fill_table(self.activity_table, [[r["source"], names.get(r["status"], r["status"]),
            str(r["findings"]), f"{r['elapsed_ms'] / 1000:.1f}s"] for r in rows])
        done = sum(r["status"] not in {"queued", "running"} for r in rows)
        self.progress.setRange(0, max(1, len(rows)))
        self.progress.setValue(done)
        self.message.setText(f"{done}/{len(rows)} source tasks finished · {sum(r['findings'] for r in rows)} observations. "
                             "Any additional domain follow-ups will appear here.")

    def _reports_tab(self):
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        layout.addWidget(label("Research assessment", "title"))
        layout.addWidget(label("Review the case, answer research questions, and cite the supporting or contradictory evidence. "
                               "Assessments are analyst opinions; original evidence remains unchanged.", "muted"))
        actions = QHBoxLayout()
        for title, action in (("Refresh assessment", self._refresh_assessment), ("Export assessment", self._export_assessment),
                              ("Open evidence report", self._export_case)):
            button = QPushButton(title)
            button.clicked.connect(action)
            actions.addWidget(button)
        layout.addLayout(actions)
        split = QSplitter(Qt.Orientation.Horizontal)
        self.questions_list = QListWidget()
        self.questions_list.setMaximumWidth(320)
        self.questions_list.setWordWrap(True)
        self.questions_list.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.questions_list.currentRowChanged.connect(self._choose_question)
        split.addWidget(self.questions_list)
        self.assessment_view = QTextBrowser()
        self.assessment_view.setOpenExternalLinks(False)
        self.assessment_view.setOpenLinks(False)
        split.addWidget(self.assessment_view)
        layout.addWidget(split, 1)
        self.answer_question = QLineEdit()
        self.answer_question.setPlaceholderText("Select a question above, or enter your own research question")
        self.answer_question.setMaxLength(500)
        layout.addWidget(self.answer_question)
        self.answer_text = QPlainTextEdit()
        self.answer_text.setPlaceholderText("Your assessment, competing explanations, and remaining uncertainty")
        self.answer_text.setMaximumHeight(100)
        layout.addWidget(self.answer_text)
        form = QFormLayout()
        self.answer_support, self.answer_counter = QLineEdit(), QLineEdit()
        self.answer_support.setPlaceholderText("Evidence IDs, separated by commas; use the buttons below")
        self.answer_counter.setPlaceholderText("Evidence IDs that contradict the assessment")
        form.addRow("Supporting evidence", self.answer_support)
        form.addRow("Counterevidence", self.answer_counter)
        layout.addLayout(form)
        buttons = QHBoxLayout()
        self.answer_status = QComboBox()
        for title, status in (("Open question", "open"), ("Supported by cited evidence", "supported"),
                              ("Mixed evidence", "mixed"), ("Not supported by cited evidence", "not_supported")):
            self.answer_status.addItem(title, status)
        buttons.addWidget(self.answer_status)
        for title, action in (("Cite selected evidence", lambda: self._cite_selected(False)),
                              ("Cite as counterevidence", lambda: self._cite_selected(True)),
                              ("Save assessment revision", self._save_assessment)):
            button = QPushButton(title)
            button.clicked.connect(action)
            buttons.addWidget(button)
        layout.addLayout(buttons)
        return root

    def _refresh_assessment(self):
        def refresh():
            case_id = self.case_combo.currentData()
            self.questions_list.blockSignals(True)
            self.questions_list.clear()
            self._assessment_review = review_case(self.state_dir, case_id) if case_id else None
            if case_id:
                for row in self._assessment_review["questions"]:
                    self.questions_list.addItem(row["status"].replace("_", " ") + " · " + row["question"])
                self.assessment_view.setMarkdown(assessment_markdown(self._assessment_review))
            else:
                self.assessment_view.setPlainText("Select a case to review its research questions and evidence.")
            self.questions_list.blockSignals(False)
            if getattr(self, "_assessment_case", None) != case_id:
                self._assessment_case = case_id
                for field in (self.answer_question, self.answer_support, self.answer_counter):
                    field.clear()
                self.answer_text.clear()
                self.answer_status.setCurrentIndex(0)
        self._guard(refresh)

    def _choose_question(self, index):
        review = getattr(self, "_assessment_review", None)
        if review and 0 <= index < len(review["questions"]):
            question = review["questions"][index]["question"]
            self.answer_question.setText(question)
            answer = next((a for a in review["assessments"] if a["question"].casefold() == question.casefold()), {})
            self.answer_text.setPlainText(answer.get("assessment", ""))
            self.answer_support.setText(", ".join(answer.get("supporting", [])))
            self.answer_counter.setText(", ".join(answer.get("counterevidence", [])))
            self.answer_status.setCurrentIndex(self.answer_status.findData(answer.get("status", "open")))

    def _cite_selected(self, counter):
        row = self._selected_row()
        if not row:
            self.message.setText("Select an evidence row in Evidence, then return here to cite it.")
            return
        field = self.answer_counter if counter else self.answer_support
        ids = [i.strip() for i in field.text().split(",") if i.strip()]
        if row["finding"].id not in ids:
            ids.append(row["finding"].id)
        field.setText(", ".join(ids))

    def _save_assessment(self):
        def save():
            answer = Answer(question=self.answer_question.text(), assessment=self.answer_text.toPlainText(),
                status=self.answer_status.currentData(), supporting=[i.strip() for i in self.answer_support.text().split(",") if i.strip()],
                counterevidence=[i.strip() for i in self.answer_counter.text().split(",") if i.strip()])
            save_answer(self.state_dir, self.case_combo.currentData(), answer)
            self._refresh_assessment()
            self.message.setText("Assessment revision saved with citations. Earlier revisions and source evidence are preserved.")
        self._guard(save)

    def _export_assessment(self):
        def export():
            review = review_case(self.state_dir, self.case_combo.currentData())
            path, selected = QFileDialog.getSaveFileName(self, "Export assessment (plaintext)", "research-assessment.md",
                                                        "Markdown (*.md);;JSON (*.json)")
            if path:
                from pathlib import Path
                Path(path).write_text(json.dumps(review, ensure_ascii=False, indent=2) if "JSON" in selected else assessment_markdown(review), encoding="utf-8")
                self.message.setText("Assessment exported as plaintext: " + path)
        self._guard(export)
