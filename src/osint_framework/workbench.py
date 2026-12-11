"""Native investigation workspace for all identifiers, saved cases, and source setup."""

import asyncio
import json
import math
import threading
import uuid
from pathlib import Path

from PySide6.QtCore import Qt, QThread, QUrl, Signal
from PySide6.QtGui import QColor, QDesktopServices, QPainterPath, QPen
from PySide6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QGraphicsEllipseItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
    QHBoxLayout,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMainWindow,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QSpinBox,
    QSplitter,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from . import __version__
from .catalog import IMPORT_CONTRACTS, free_selection, inventory, modules
from .core.audit import AuditLog
from .core.cases import CaseStore
from .core.correlator import correlate
from .core.credentials import KEY_NAMES, load_secrets, save_secret
from .core.schema import Entity, Finding, ModuleResult, QueryContext, RunReport, normalize
from .desktop import POLICY_TEXT, STYLE, PhoneWindow, label, synthetic_outcome, table
from .documents import import_document
from .followups import Followups
from .integrations.stix_exchange import export_stix
from .jobs import JobStore, work_once
from .modules.extraction_pages import PAGE_SOURCES
from .report import write_report
from .research import research, source_plan
from .research_workspace import ResearchWorkspace
from .workflow import Outcome, detect_type, import_report, investigate, make_context, save_outcome


def synthetic_case(state, out):
    store = CaseStore(state)
    case_id = store.create("Synthetic example investigation")
    phone = synthetic_outcome(Path(out))
    store.add(case_id, phone.report)
    context = QueryContext(query="example.org", input_type="domain", purpose="Synthetic case demonstration", authorized=True)
    findings = [Finding(source="synthetic_fixture", subject=context.entity,
                relation="publishes_email", object=Entity(kind="email", value="hello@example.org"),
                evidence_url="https://example.org/contact", confidence="tentative",
                legal_basis="Synthetic fixture; no collection", metadata={"synthetic": True,
                "excerpt": "Fictional company contact: hello@example.org"}),
                Finding(source="synthetic_fixture", subject=context.entity, relation="has_subdomain",
                object=Entity(kind="domain", value="www.example.org"), evidence_url="https://example.org/",
                legal_basis="Synthetic fixture; no collection", metadata={"synthetic": True})]
    report = RunReport(run_id="synthetic-case-" + uuid.uuid4().hex[:10], context=context,
                       results=[ModuleResult(module="synthetic_fixture", status="ok", findings=findings)],
                       graph=correlate(findings), notes=["SYNTHETIC DEMO: invented observations; no provider queried."])
    return save_outcome(report, state, out, case_id)


class InvestigationWorker(QThread):
    completed = Signal(object)
    failed = Signal(str)
    activity = Signal(object)

    def __init__(self, *, mode, context, source_names, file, tool, state, out, case_id, secrets, language="eng", intent=None, parent=None):
        super().__init__(parent)
        self.mode, self.context, self.source_names = mode, context, source_names
        self.file, self.tool, self.state, self.out, self.case_id = file, tool, state, out, case_id
        self.secrets, self.language = dict(secrets), language
        self.intent = intent
        self.cancel_event = threading.Event()

    def run(self):
        try:
            if self.mode == "demo":
                outcome = synthetic_case(self.state, self.out)
            elif self.mode == "collection":
                from .planning import plan_research
                plan = plan_research(self.context, self.intent, state=self.state, secrets=self.secrets)
                for row in plan["sources"]:
                    row["selected"] = row["source"] in self.source_names
                plan = plan_research(self.context, self.intent, sources=plan["sources"])
                outcome = asyncio.run(investigate(self.context, self.source_names, self.state, self.out,
                    case_id=self.case_id, secrets=self.secrets, cancel_event=self.cancel_event,
                    progress=self.activity.emit, research_plan=plan))
            elif self.mode in {"research", "deep_research"}:
                outcome = asyncio.run(research(self.context, self.state, self.out, case_id=self.case_id,
                    secrets=self.secrets, cancel_event=self.cancel_event, max_pivots=3 if self.mode == "deep_research" else 0,
                    profile=(self.intent or {}).get("profile", "quick"), intent=self.intent, progress=self.activity.emit))
            elif self.mode == "import":
                outcome = asyncio.run(import_report(self.context, self.tool, self.file, self.state, self.out, case_id=self.case_id))
            elif self.mode == "queue":
                job = asyncio.run(work_once(self.state, self.out, stop_event=self.cancel_event))
                if not job or not job.get("run_id"):
                    self.failed.emit("No completed run: queue is empty, not due, or the job failed. Review the Jobs tab.")
                    return
                report = next(r for r in CaseStore(self.state).reports(job["case_id"]) if r.run_id == job["run_id"])
                outcome = Outcome(report, {}, job["case_id"])
            else:
                outcome = asyncio.run(import_document(self.context, self.file, self.state, self.out, case_id=self.case_id,
                                                       language=self.language, cancel_event=self.cancel_event))
            self.completed.emit(outcome)
        except Exception as exc:
            # Imported records and provider errors can contain credentials or raw personal data.
            self.failed.emit(f"The run stopped ({type(exc).__name__}). Check the selected input, source requirements, "
                             "export contract and file limits. Completed earlier runs remain in the case.")
        finally:
            self.secrets.clear()


class EvidenceGraph(QGraphicsView):
    selected = Signal(str, str)
    evidence_selected = Signal(list)

    def __init__(self):
        super().__init__()
        self.setScene(QGraphicsScene(self))
        self.setMinimumHeight(220)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.scene().selectionChanged.connect(self._selected)

    def display(self, graph):
        self.scene().clear()
        nodes = graph.get("nodes", [])[:200]
        positions = {}
        for index, node in enumerate(nodes):
            angle = 2 * math.pi * index / max(1, len(nodes))
            radius = 180 + (index // 20) * 75
            positions[node["id"]] = (math.cos(angle) * radius, math.sin(angle) * radius)
        parallel = {}
        for edge in graph.get("edges", [])[:1500]:
            if edge["source"] in positions and edge["target"] in positions:
                start, end = positions[edge["source"]], positions[edge["target"]]
                pair = tuple(sorted((edge["source"], edge["target"])))
                index = parallel.get(pair, 0)
                parallel[pair] = index + 1
                path = QPainterPath()
                path.moveTo(*start)
                if start == end:
                    span = 40 + index * 18
                    path.cubicTo(start[0] + span, start[1] - span,
                                 start[0] - span, start[1] - span, *end)
                else:
                    # Use a canonical orientation so reciprocal relations stay separate.
                    a, b = positions[pair[0]], positions[pair[1]]
                    length = math.hypot(b[0] - a[0], b[1] - a[1])
                    offset = (index // 2 + 1) * 24 * (1 if index % 2 == 0 else -1)
                    path.quadTo((a[0] + b[0]) / 2 - (b[1] - a[1]) * offset / length,
                                (a[1] + b[1]) / 2 + (b[0] - a[0]) * offset / length, *end)
                item = self.scene().addPath(path, QPen(QColor("#486878"), 3))
                item.setToolTip(edge.get("relation", "") + " · " + edge.get("confidence", ""))
                item.setFlag(QGraphicsEllipseItem.GraphicsItemFlag.ItemIsSelectable)
                item.setData(2, edge.get("evidence_ids", []))
                item.setZValue(-1)
        for node in nodes:
            x, y = positions[node["id"]]
            item = QGraphicsEllipseItem(-7, -7, 14, 14)
            item.setPos(x, y)
            item.setBrush(QColor("#79d9bd"))
            item.setPen(QPen(QColor("#79d9bd")))
            item.setFlag(QGraphicsEllipseItem.GraphicsItemFlag.ItemIsSelectable)
            item.setData(0, node["kind"])
            item.setData(1, node["value"])
            if node["kind"] == "display_group":
                item.setData(2, node.get("evidence_ids", []))
            item.setToolTip(node["kind"] + ": " + node["value"])
            self.scene().addItem(item)
            text = QGraphicsSimpleTextItem(node["value"][:35], item)
            text.setBrush(QColor("#e5edf4"))
            text.setPos(12, -9)
        self.resetTransform()
        self.fitInView(self.scene().itemsBoundingRect().adjusted(-30, -30, 30, 30), Qt.AspectRatioMode.KeepAspectRatio)

    def _selected(self):
        items = self.scene().selectedItems()
        if items:
            if items[0].data(2) is not None:
                self.evidence_selected.emit(items[0].data(2))
            else:
                self.selected.emit(items[0].data(0), items[0].data(1))

    def wheelEvent(self, event):  # noqa: N802
        factor = 1.15 if event.angleDelta().y() > 0 else 1 / 1.15
        if 0.03 < self.transform().m11() * factor < 12:
            self.scale(factor, factor)


class WorkbenchWindow(ResearchWorkspace, QMainWindow):
    def __init__(self, state_dir, out_dir):
        super().__init__()
        self.state_dir, self.out_dir = Path(state_dir), Path(out_dir)
        self.store = CaseStore(self.state_dir)
        self.secrets, self._job, self._outcome = {}, None, None
        self._shown, self._closing, self._graph_entity = [], False, None
        self.setWindowTitle("OSINT Framework · Research workspace")
        self.resize(1280, 950)
        self.setMinimumSize(1050, 750)
        self.setStyleSheet(STYLE)
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        self.setCentralWidget(root)
        layout.setContentsMargins(22, 16, 22, 16)
        layout.addWidget(label("OSINT CORRELATION FRAMEWORK / RESEARCH WORKSPACE " + __version__, "eyebrow"))
        self.storage_label = label("Encrypted workspace · automatic evidence is encrypted; report and STIX exports create plaintext files."
            if self.store.vault.enabled else "Local workspace · evidence is stored as plaintext. Use osint vault init for a new encrypted workspace.", "muted")
        layout.addWidget(self.storage_label)
        casebar = QHBoxLayout()
        self.case_combo, self.case_title = QComboBox(), QLineEdit()
        self.case_title.setPlaceholderText("Title for a new case")
        create = QPushButton("Create case")
        create.clicked.connect(self._create_case)
        casebar.addWidget(label("Case", wrap=False))
        casebar.addWidget(self.case_combo, 2)
        casebar.addWidget(self.case_title, 2)
        casebar.addWidget(create)
        layout.addLayout(casebar)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._investigation_tab(), "Investigate")
        self.tabs.addTab(self._case_tab(), "Case evidence and graph")
        self.tabs.addTab(self._sources_tab(), "Sources and credentials")
        self.tabs.addTab(self._jobs_tab(), "Jobs and schedules")
        self.tabs.addTab(self._followups_tab(), "Reviewed follow-ups")
        self.tabs.addTab(self._plan_tab(), "Case plan")
        self.tabs.addTab(self._home_tab(), "Home")
        self.tabs.addTab(self._reports_tab(), "Reports")
        self.tabs.tabBar().hide()
        self.navigation = QListWidget()
        self.navigation.setFixedWidth(170)
        self.navigation.setAccessibleName("Workspace navigation")
        self._nav_indices = [6, 0, 1, 7, 4, 5, 3, 2]
        self.navigation.addItems(["Home", "Research", "Evidence", "Reports", "Next questions", "Saved plans", "Jobs", "Sources & settings"])
        self.navigation.currentRowChanged.connect(lambda row: self.tabs.setCurrentIndex(self._nav_indices[row]) if row >= 0 else None)
        self.tabs.currentChanged.connect(lambda index: self.navigation.setCurrentRow(self._nav_indices.index(index)))
        self.tabs.currentChanged.connect(lambda index: self._refresh_assessment() if index == 7 else None)
        workspace = QHBoxLayout()
        workspace.addWidget(self.navigation)
        workspace.addWidget(self.tabs, 1)
        layout.addLayout(workspace, 1)
        self._activity = {}
        self.activity_table = table(["SOURCE", "ACTIVITY", "OBSERVATIONS", "ELAPSED"])
        self.activity_table.setMaximumHeight(130)
        self.activity_table.hide()
        layout.addWidget(self.activity_table)
        self.progress = QProgressBar()
        self.progress.hide()
        layout.addWidget(self.progress)
        self.message = label("Ready. Source readiness checks do not contact providers.", "muted")
        layout.addWidget(self.message)
        self.stop_button = QPushButton("Stop collection — keep completed evidence")
        self.stop_button.clicked.connect(self._cancel)
        self.stop_button.hide()
        layout.addWidget(self.stop_button)
        self.case_combo.currentIndexChanged.connect(self._refresh_case)
        self.case_combo.currentIndexChanged.connect(self._refresh_plans)
        self._refresh_cases()
        self._refresh_sources()
        self.navigation.setCurrentRow(0)

    def _plan_tab(self):
        root = QWidget()
        layout = QVBoxLayout(root)
        layout.addWidget(label("Plan several identifiers in the selected case", "title"))
        layout.addWidget(label("One identifier per line (up to 10). Use type:value, for example email:hello@example.org or url:https://example.org/profile. "
                               "A plan uses public sources without API keys and never assumes the identifiers belong to one person.", "muted"))
        self.plan_seeds = QPlainTextEdit()
        self.plan_seeds.setPlaceholderText("phone:+12025550123\nemail:hello@example.org\ndomain:example.org")
        self.plan_seeds.setMaximumHeight(150)
        layout.addWidget(self.plan_seeds)
        self.plan_purpose = QLineEdit()
        self.plan_purpose.setPlaceholderText("Purpose or engagement ID — at least 8 characters")
        layout.addWidget(self.plan_purpose)
        self.plan_budget = QSpinBox()
        self.plan_budget.setRange(1, 200)
        self.plan_budget.setValue(100)
        budget = QFormLayout()
        budget.addRow("Total HTTP budget across all seeds", self.plan_budget)
        layout.addLayout(budget)
        self.plan_authorized = QCheckBox("These case queries are authorized; I accept the investigation policy.")
        layout.addWidget(self.plan_authorized)
        actions = QHBoxLayout()
        for title, handler in (("Preview coverage", self._preview_case_plan), ("Save draft plan", self._save_case_plan),
                               ("Refresh saved plans", self._refresh_plans)):
            button = QPushButton(title)
            button.clicked.connect(handler)
            actions.addWidget(button)
        layout.addLayout(actions)
        self.plan_combo = QComboBox()
        self.plan_combo.currentIndexChanged.connect(self._show_saved_plan)
        layout.addWidget(self.plan_combo)
        queue = QPushButton("Queue selected saved plan")
        queue.clicked.connect(self._queue_case_plan)
        layout.addWidget(queue)
        layout.addWidget(label("Queued plans run through Jobs and schedules → Process one due job, or the CLI worker. "
                               "Requeueing the same saved plan does not duplicate jobs. Seeds with no ready sources need local imports.", "muted"))
        self.plan_preview = QPlainTextEdit()
        self.plan_preview.setReadOnly(True)
        layout.addWidget(self.plan_preview, 1)
        return root

    def _plan_request(self):
        from .case_plans import CasePlanInput
        if not self.plan_authorized.isChecked():
            raise ValueError("Confirm authorization for the case queries")
        if len(self.plan_purpose.text().strip()) < 8:
            raise ValueError("Enter a purpose of at least 8 characters")
        seeds = []
        for line in self.plan_seeds.toPlainText().splitlines():
            if not line.strip():
                continue
            kind, _, query = line.strip().partition(":")
            if kind not in {"phone", "email", "username", "domain", "ip", "url", "name", "auto"}:
                kind, query = "auto", line.strip()
            seeds.append({"type": kind, "query": query.strip()})
        return CasePlanInput(seeds=seeds, purpose=self.plan_purpose.text().strip(), authorized=True,
                             max_requests=self.plan_budget.value())

    def _preview_case_plan(self):
        try:
            from .case_plans import format_plan, preview_plan
            self.plan_preview.setPlainText(format_plan(preview_plan(self._plan_request(), state=self.state_dir)))
            self.message.setText("Coverage preview ready. No provider requests were made.")
        except ValueError as exc:
            self.message.setText(str(exc))

    def _save_case_plan(self):
        try:
            from .case_plans import CasePlans
            result = CasePlans(self.state_dir).create_plan(self.case_combo.currentData(), self._plan_request())
            self._refresh_plans()
            self.plan_combo.setCurrentIndex(self.plan_combo.findData(result["id"]))
            self.message.setText("Draft saved. Review its coverage before queueing.")
        except ValueError as exc:
            self.message.setText(str(exc))

    def _refresh_plans(self):
        from .case_plans import CasePlans
        self.plan_combo.blockSignals(True)
        self.plan_combo.clear()
        case_id = self.case_combo.currentData()
        if case_id:
            for plan in CasePlans(self.state_dir).list_plans(case_id):
                self.plan_combo.addItem(plan["status"] + " · " + plan["id"], plan["id"])
        self.plan_combo.blockSignals(False)
        self._show_saved_plan()

    def _show_saved_plan(self):
        from .case_plans import CasePlans, format_plan
        self.plan_preview.clear()
        if self.case_combo.currentData() and self.plan_combo.currentData():
            result = CasePlans(self.state_dir).plan(self.case_combo.currentData(), self.plan_combo.currentData())
            self.plan_preview.setPlainText(format_plan(result["plan"], status=result["status"], job_ids=result["job_ids"]))

    def _queue_case_plan(self):
        try:
            from .case_plans import CasePlans
            if not self.plan_authorized.isChecked():
                raise ValueError("Confirm authorization before queueing the saved plan")
            if not AuditLog(self.state_dir).consented():
                AuditLog(self.state_dir).accept_policy()
            result = CasePlans(self.state_dir).queue_plan(self.case_combo.currentData(), self.plan_combo.currentData())
            self._refresh_plans()
            self.plan_combo.setCurrentIndex(self.plan_combo.findData(result["id"]))
            self._refresh_jobs()
            self.message.setText(f"Plan has {len(result['job_ids'])} jobs. Use Jobs and schedules to run them.")
        except ValueError as exc:
            self.message.setText(str(exc))

    def _investigation_tab(self):
        scroll, form = QScrollArea(), QWidget()
        self.investigation_scroll = scroll
        scroll.setWidgetResizable(True)
        scroll.setWidget(form)
        self.query_form = form
        layout = QVBoxLayout(form)
        self._research_controls(layout)
        row = QHBoxLayout()
        self.query_input, self.type_combo, self.region_input = QLineEdit(), QComboBox(), QLineEdit()
        self.query_input.setPlaceholderText("Phone, email, username, domain, IP, URL or name")
        self.type_combo.addItems(["auto", "phone", "email", "username", "domain", "ip", "url", "name"])
        self.region_input.setPlaceholderText("Phone country: IN, US…")
        self.region_input.setMaximumWidth(185)
        row.addWidget(self.query_input, 3)
        row.addWidget(self.type_combo)
        row.addWidget(self.region_input)
        layout.addLayout(row)
        self.detected_label = label("Auto detection is a suggestion; choose the type to correct it.", "muted")
        layout.addWidget(self.detected_label)
        self.purpose_input = QLineEdit()
        self.purpose_input.setPlaceholderText("Purpose or engagement ID (at least 8 characters)")
        layout.addWidget(label("Purpose — required, at least 8 characters", "muted"))
        layout.addWidget(self.purpose_input)
        choices = QHBoxLayout()
        self.mode_combo, self.import_combo = QComboBox(), QComboBox()
        self.mode_combo.addItem("Collect from selected sources", "collection")
        self.mode_combo.addItem("Import a tool export", "import")
        self.mode_combo.addItem("Extract a local document", "document")
        self.mode_combo.addItem("Guided research — use the selected source profile", "research")
        self.mode_combo.addItem("Deep domain research — up to 3 subdomain pivots", "deep_research")
        self.import_combo.addItems(list(IMPORT_CONTRACTS))
        choices.addWidget(self.mode_combo)
        choices.addWidget(self.import_combo)
        self.language_input = QLineEdit("eng")
        self.language_input.setPlaceholderText("OCR languages, e.g. eng+hin")
        choices.addWidget(self.language_input)
        layout.addLayout(choices)
        file_row = QHBoxLayout()
        self.file_input = QLineEdit()
        self.file_input.setPlaceholderText("Local export or document path")
        browse = QPushButton("Browse")
        self.browse_button = browse
        browse.clicked.connect(self._browse)
        file_row.addWidget(self.file_input, 1)
        file_row.addWidget(browse)
        layout.addLayout(file_row)
        self.contract_label = label("", "muted")
        layout.addWidget(self.contract_label)
        self.coverage_label = label("Paste an identifier to preview coverage.", "muted")
        layout.addWidget(self.coverage_label)
        self.preview_toggle = QCheckBox("Show research questions and coverage gaps")
        layout.addWidget(self.preview_toggle)
        self.research_preview = QPlainTextEdit()
        self.research_preview.setReadOnly(True)
        self.research_preview.setMinimumHeight(160)
        self.research_preview.setMaximumHeight(240)
        self.research_preview.hide()
        self.preview_toggle.toggled.connect(self.research_preview.setVisible)
        layout.addWidget(self.research_preview)
        self.advanced_toggle = QCheckBox("Advanced · sources, permitted pages, and limits")
        layout.addWidget(self.advanced_toggle)
        self.advanced_options = QWidget()
        layout.addWidget(self.advanced_options)
        self.advanced_toggle.toggled.connect(self.advanced_options.setVisible)
        main_layout = layout
        layout = QVBoxLayout(self.advanced_options)
        layout.setContentsMargins(0, 0, 0, 0)
        self.source_list = QListWidget()
        self.source_list.setMinimumHeight(155)
        self.source_list.setMaximumHeight(235)
        layout.addWidget(self.source_list)
        select_free = QPushButton("Select compatible sources without API keys")
        self.select_free_button = select_free
        select_free.clicked.connect(self._select_free)
        layout.addWidget(select_free)
        select_ready = QPushButton("Select all compatible ready sources")
        self.select_ready_button = select_ready
        select_ready.clicked.connect(lambda: self._select_free(broad=True))
        layout.addWidget(select_ready)
        scope = QFormLayout()
        self.hosts_input, self.terms_input, self.pages_input = QLineEdit(), QLineEdit(), QLineEdit()
        self.hosts_input.setPlaceholderText("Exact permitted hostnames, separated by commas")
        self.terms_input.setPlaceholderText("Reviewed collection permission URL")
        self.pages_input.setPlaceholderText("Exact page URLs for phone evidence, separated by commas")
        scope.addRow("Page scope", self.hosts_input)
        scope.addRow("Permission", self.terms_input)
        scope.addRow("Phone pages", self.pages_input)
        layout.addLayout(scope)
        limits = QHBoxLayout()
        self.max_pages, self.max_requests = QSpinBox(), QSpinBox()
        self.max_pages.setRange(1, 20)
        self.max_pages.setValue(3)
        self.max_requests.setRange(1, 200)
        self.max_requests.setValue(50)
        limits.addWidget(label("Max pages", wrap=False))
        limits.addWidget(self.max_pages)
        limits.addWidget(label("HTTP request budget", wrap=False))
        limits.addWidget(self.max_requests)
        self.snapshot_check = QCheckBox("Preserve fetched page evidence locally")
        self.snapshot_check.setChecked(True)
        limits.addWidget(self.snapshot_check)
        limits.addStretch()
        layout.addLayout(limits)
        layout = main_layout
        self.advanced_options.hide()
        self.authorized_check = QCheckBox("This investigation is authorized; I accept the policy below.")
        layout.addWidget(self.authorized_check)
        layout.addWidget(label(POLICY_TEXT, "muted"))
        buttons = QHBoxLayout()
        self.run_button, self.demo_button = QPushButton("Run investigation"), QPushButton("Try synthetic case")
        self.run_button.setObjectName("primary")
        self.run_button.clicked.connect(self._submit)
        self.demo_button.clicked.connect(self._demo)
        buttons.addWidget(self.run_button)
        buttons.addWidget(self.demo_button)
        layout.addLayout(buttons)
        layout.addStretch()
        self.query_input.textChanged.connect(self._refresh_sources)
        self.type_combo.currentIndexChanged.connect(self._refresh_sources)
        for field in (self.hosts_input, self.terms_input, self.pages_input, self.region_input):
            field.textChanged.connect(self._sync_guided_selection)
        self.mode_combo.currentIndexChanged.connect(self._mode_changed)
        self.import_combo.currentIndexChanged.connect(self._mode_changed)
        self.source_list.itemChanged.connect(self._refresh_coverage)
        self.question_input.textChanged.connect(self._refresh_coverage)
        self.languages_input.textChanged.connect(self._refresh_coverage)
        self.search_terms_input.textChanged.connect(self._refresh_coverage)
        for checkbox in self.topic_checks.values():
            checkbox.toggled.connect(self._sync_guided_selection)
        self.playbook_combo.currentIndexChanged.connect(self._sync_guided_selection)
        self.profile_combo.currentIndexChanged.connect(self._sync_guided_selection)
        self.max_pages.valueChanged.connect(self._refresh_coverage)
        self.max_requests.valueChanged.connect(self._refresh_coverage)
        self._mode_changed()
        return scroll

    def _case_tab(self):
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        actions = QHBoxLayout()
        self.filter_input = QLineEdit()
        self.filter_input.setPlaceholderText("Filter evidence by identifier, source, date, or review decision")
        self.filter_input.textChanged.connect(self._refresh_case)
        actions.addWidget(self.filter_input, 1)
        for title, handler in (("Open case report", self._export_case), ("Export STIX", self._export_stix),
                               ("Identity brief", self._identity_brief), ("Analyze evidence", self._analyze),
                               ("Stop current run", self._cancel)):
            button = QPushButton(title)
            button.clicked.connect(handler)
            actions.addWidget(button)
        layout.addLayout(actions)
        self.case_stats = label("No evidence saved yet.", "muted")
        layout.addWidget(self.case_stats)
        split = QSplitter(Qt.Orientation.Vertical)
        self.graph = EvidenceGraph()
        self.graph.selected.connect(self._graph_selected)
        self.graph.evidence_selected.connect(self._graph_evidence)
        split.addWidget(self.graph)
        self.evidence_table = table(["SUBJECT", "RELATION", "OBSERVATION", "SOURCE", "REVIEW"])
        self.evidence_table.itemSelectionChanged.connect(self._inspect)
        split.addWidget(self.evidence_table)
        split.setSizes([260, 230])
        layout.addWidget(split, 1)
        self.details = QPlainTextEdit()
        self.details.setReadOnly(True)
        self.details.setMaximumHeight(175)
        layout.addWidget(self.details)
        reviewbar = QHBoxLayout()
        self.review_combo, self.review_reason = QComboBox(), QLineEdit()
        self.review_combo.addItems(["unreviewed", "accepted", "rejected"])
        self.review_reason.setPlaceholderText("Reason for your evidence review")
        save = QPushButton("Save review")
        save.clicked.connect(self._review)
        pivot = QPushButton("Use selected identifier")
        pivot.clicked.connect(self._pivot)
        source = QPushButton("Open evidence source")
        source.clicked.connect(self._open_source)
        for widget in (self.review_combo, self.review_reason, save, pivot, source):
            reviewbar.addWidget(widget)
        layout.addLayout(reviewbar)
        notes = QHBoxLayout()
        self.note_input = QLineEdit()
        self.note_input.setPlaceholderText("Add a case note; saved without changing source evidence")
        save_note = QPushButton("Save note")
        save_note.clicked.connect(self._note)
        notes.addWidget(self.note_input, 1)
        notes.addWidget(save_note)
        layout.addLayout(notes)
        self.run_combo = QComboBox()
        load = QPushButton("Load saved run for another lookup")
        load.clicked.connect(self._load_run)
        runs = QHBoxLayout()
        runs.addWidget(self.run_combo, 1)
        runs.addWidget(load)
        layout.addLayout(runs)
        return root

    def _sources_tab(self):
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        layout.addWidget(label("Live collection, installed runners, and offline imports are listed separately. Readiness is a local setup check.", "muted"))
        self.catalog_table = table(["SOURCE", "MODE / ACCESS", "SETUP", "LAST PROVIDER OUTCOME"])
        layout.addWidget(self.catalog_table, 1)
        keys = QHBoxLayout()
        self.key_combo, self.key_value = QComboBox(), QLineEdit()
        self.key_combo.addItems(list(KEY_NAMES))
        self.key_value.setEchoMode(QLineEdit.EchoMode.Password)
        self.key_value.setPlaceholderText("Credential value; hidden and excluded from reports")
        keys.addWidget(self.key_combo)
        keys.addWidget(self.key_value, 1)
        layout.addLayout(keys)
        self.persist_key = QCheckBox("Also save this credential in the operating system keychain")
        layout.addWidget(self.persist_key)
        actions = QHBoxLayout()
        for text, callback in (("Use credential", self._set_key), ("Load OS keychain", self._load_keys),
                               ("Clear session credentials", self._clear_keys), ("Refresh setup status", self._refresh_sources),
                               ("Repository coverage", self._show_repository_coverage)):
            button = QPushButton(text)
            button.clicked.connect(callback)
            actions.addWidget(button)
        layout.addLayout(actions)
        layout.addWidget(label("Saved keys require an OS-backed keychain. Session keys are cleared when the window closes. Provider subscriptions remain separate.", "muted"))
        return root

    def _show_repository_coverage(self):
        from .repository_coverage import repository_coverage
        dialog = QDialog(self)
        dialog.setWindowTitle("Repository coverage and remaining gaps")
        dialog.resize(1000, 650)
        layout = QVBoxLayout(dialog)
        search = QLineEdit()
        search.setPlaceholderText("Filter by repository, capability, integration status, or limitation")
        layout.addWidget(search)
        view = QPlainTextEdit()
        view.setReadOnly(True)
        rows = repository_coverage()
        def display():
            selected = [row for row in rows if search.text().strip().casefold() in json.dumps(row).casefold()]
            view.setPlainText("\n\n".join(
                f"{row['repository']} — {row['status']}\n{row['url']}\nAvailable: {row['available']}\nRemaining: {row['remaining']}"
                + ("\nValidation: " + row["validation"] if row.get("validation") else "") for row in selected))
        search.textChanged.connect(display)
        display()
        layout.addWidget(view)
        dialog.exec()

    def _followups_tab(self):
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        layout.addWidget(label("Propose evidence-linked queries, inspect the supporting claim, then approve individual follow-ups. Approval queues one query; use Jobs to process it. Restricted intelligence is excluded.", "muted"))
        refresh = QPushButton("Find follow-ups in selected case")
        refresh.clicked.connect(self._propose_followups)
        layout.addWidget(refresh)
        self.followup_table = table(["IDENTIFIER", "TYPE", "SOURCE", "STATUS"])
        self.followup_table.itemSelectionChanged.connect(self._inspect_followup)
        layout.addWidget(self.followup_table, 1)
        self.followup_details = QPlainTextEdit()
        self.followup_details.setReadOnly(True)
        self.followup_details.setMaximumHeight(180)
        layout.addWidget(self.followup_details)
        self.followup_reason = QLineEdit()
        self.followup_reason.setPlaceholderText("Why this follow-up is authorized and relevant (8+ characters)")
        layout.addWidget(self.followup_reason)
        actions = QHBoxLayout()
        for title, approve in (("Approve selected and queue", True), ("Reject selected", False)):
            button = QPushButton(title)
            button.clicked.connect(lambda checked=False, decision=approve: self._review_followup(decision))
            actions.addWidget(button)
        layout.addLayout(actions)
        self.followup_rows = []
        return root

    def _propose_followups(self):
        def propose():
            self.followup_rows = Followups(self.state_dir).propose(self.case_combo.currentData())
            self._display_followups()
            self.message.setText("Follow-up proposals created locally. Nothing was collected.")
        self._guard(propose)

    def _display_followups(self):
        PhoneWindow._fill_table(self.followup_table, [[r["payload"]["entity"]["value"], r["payload"]["entity"]["kind"],
            r["payload"]["source"], r["status"]] for r in self.followup_rows])

    def _inspect_followup(self):
        index = self.followup_table.currentRow()
        if 0 <= index < len(self.followup_rows):
            row = self.followup_rows[index]
            claim = row["payload"]
            lines = [f"Follow up: {claim['entity']['value']} ({claim['entity']['kind']})",
                     f"Supporting claim: {claim['parent_subject']['value']} → {claim['relation']} → {claim['entity']['value']}",
                     f"Source: {claim['source']} · Confidence: {claim['confidence']}",
                     f"Evidence: {claim['evidence_url']}",
                     f"Status: {row['status']} · Identity remains unverified."]
            if row.get("reason"):
                lines.append("Review reason: " + row["reason"])
            self.followup_details.setPlainText("\n".join(lines))

    def _review_followup(self, approve):
        def review():
            index = self.followup_table.currentRow()
            if not 0 <= index < len(self.followup_rows):
                raise ValueError("Select a proposed follow-up")
            case_id = self.case_combo.currentData()
            result = Followups(self.state_dir).decide(case_id, self.followup_rows[index]["id"], approve=approve,
                                                    reason=self.followup_reason.text())
            self.followup_rows = Followups(self.state_dir).list_proposals(case_id)
            self._display_followups()
            self._refresh_jobs()
            self.message.setText("Follow-up " + result["status"] + (". Run the queued job from Jobs and schedules." if approve else "."))
        self._guard(review)

    def _jobs_tab(self):
        root, layout = QWidget(), QVBoxLayout()
        root.setLayout(layout)
        layout.addWidget(label("Queue the authorized collection form, or create finite scheduled rechecks. A worker must be running for due jobs to execute.", "muted"))
        row = QHBoxLayout()
        self.repeat_count, self.interval_hours = QSpinBox(), QSpinBox()
        self.repeat_count.setRange(1, 100)
        self.interval_hours.setRange(1, 8760)
        self.interval_hours.setValue(24)
        row.addWidget(label("Total runs", wrap=False))
        row.addWidget(self.repeat_count)
        row.addWidget(label("Hours between runs", wrap=False))
        row.addWidget(self.interval_hours)
        for text, callback in (("Queue current form", self._enqueue), ("Process one due job", self._process_job),
                               ("Refresh jobs", self._refresh_jobs), ("Resume selected job", self._resume_job), ("Cancel selected schedule", self._cancel_job)):
            button = QPushButton(text)
            button.clicked.connect(callback)
            row.addWidget(button)
        layout.addLayout(row)
        self.jobs_table = table(["JOB", "CASE", "STATUS", "DUE", "RUNS LEFT"])
        layout.addWidget(self.jobs_table)
        layout.addWidget(label("Continuous worker: osint jobs worker --continuous. Team API: osint team serve. These services start only when you run them. Encrypted workspaces also require an unlocked worker process.", "muted"))
        self.queue_rows = []
        return root

    def _select_free(self, _checked=False, *, broad=False):
        def select():
            context = make_context(self.query_input.text(), self.type_combo.currentText(), "Source selection preview", True,
                region=self.region_input.text() or None, allowed_hosts=[x.strip() for x in self.hosts_input.text().split(",") if x.strip()],
                terms_url=self.terms_input.text().strip() or None, seed_urls=[x.strip() for x in self.pages_input.text().split(",") if x.strip()])
            selected = [row["source"] for row in source_plan(context, secrets=self.secrets, state=self.state_dir) if row["selected"]] if broad else free_selection(context)
            for i in range(self.source_list.count()):
                item = self.source_list.item(i)
                item.setCheckState(Qt.CheckState.Checked if item.data(Qt.ItemDataRole.UserRole) in selected else Qt.CheckState.Unchecked)
            self.message.setText("Selected compatible ready sources." if broad else "Selected compatible no-key sources. Page collectors are included only when their scope fields are supplied.")
        self._guard(select)

    def _enqueue(self):
        def enqueue():
            if self._job or self.mode_combo.currentData() != "collection":
                raise ValueError("Queue supports idle collection mode; imports and document paths stay local")
            context, names = self.build_request()
            case_id = self.case_combo.currentData()
            if not case_id:
                raise ValueError("Create or select a case before queueing")
            AuditLog(self.state_dir).accept_policy()
            identifier = JobStore(self.state_dir).enqueue(case_id, context, names,
                repeat=self.repeat_count.value(), interval_seconds=self.interval_hours.value() * 3600)
            self.authorized_check.setChecked(False)
            self._refresh_jobs()
            self.message.setText("Queued " + identifier + ". Worker credentials come from its environment, not this window's session keys.")
        self._guard(enqueue)

    def _refresh_jobs(self):
        def refresh():
            from datetime import datetime, timezone
            self.queue_rows = JobStore(self.state_dir).jobs(self.case_combo.currentData())
            PhoneWindow._fill_table(self.jobs_table, [[row["id"], row["case_id"], row["status"],
                datetime.fromtimestamp(row["due"], timezone.utc).isoformat()[:19], str(row["remaining"])] for row in self.queue_rows])
        self._guard(refresh)

    def _cancel_job(self):
        index = self.jobs_table.currentRow()
        if 0 <= index < len(self.queue_rows):
            self._guard(lambda: JobStore(self.state_dir).cancel(self.queue_rows[index]["id"]))
            self._refresh_jobs()

    def _resume_job(self):
        def resume():
            row = self.jobs_table.currentRow()
            if row < 0:
                raise ValueError("Select a stopped one-shot job to resume")
            JobStore(self.state_dir).resume(self.queue_rows[row]["id"])
            self._refresh_jobs()
            self.message.setText("Job queued for recovery within its original budget. Process one due job to continue.")
        self._guard(resume)

    def _process_job(self):
        if not self._job:
            self._begin(InvestigationWorker(mode="queue", context=None, source_names=[], file="", tool="",
                state=self.state_dir, out=self.out_dir, case_id=None, secrets={}, parent=self))

    def _analyze(self):
        def analyze():
            from .analysis import analyze_case
            self.details.setPlainText(json.dumps(analyze_case(self.state_dir, self.case_combo.currentData()), indent=2))
        self._guard(analyze)

    def _identity_brief(self):
        def show():
            from .analysis import identity_brief, identity_brief_markdown
            result = identity_brief(self.state_dir, self.case_combo.currentData())
            self.details.setPlainText(identity_brief_markdown(result))
        self._guard(show)

    def _mode_changed(self):
        mode = self.mode_combo.currentData()
        self.import_combo.setEnabled(mode == "import")
        self.import_combo.setVisible(mode == "import")
        self.file_input.setEnabled(mode in {"import", "document"})
        self.file_input.setVisible(mode in {"import", "document"})
        self.browse_button.setVisible(mode in {"import", "document"})
        self.language_input.setEnabled(mode == "document")
        self.language_input.setVisible(mode == "document")
        self.source_list.setEnabled(mode == "collection")
        self.select_free_button.setEnabled(mode == "collection")
        self.select_ready_button.setEnabled(mode == "collection")
        if hasattr(self, "advanced_toggle"):
            self.advanced_toggle.setChecked(mode == "collection")
        self.contract_label.setText(IMPORT_CONTRACTS[self.import_combo.currentText()] if mode == "import" else
            "Automatically selects ready public sources, uses one shared request budget, and reports coverage gaps. Deep mode adds at most 3 discovered subdomains; domain input required." if mode in {"research", "deep_research"} else
            "Local TXT/HTML/PDF/DOCX and image OCR. OCR needs installed Tesseract and language packs." if mode == "document" else
            "Choose sources below. Additional page collection needs exact host scope and a permission reference.")
        self._sync_guided_selection()

    def _sync_guided_selection(self, *_):
        if self.mode_combo.currentData() not in {"research", "deep_research"}:
            self._refresh_coverage()
            return
        try:
            context = make_context(self.query_input.text(), self.type_combo.currentText(), "Source selection preview", True,
                region=self.region_input.text() or None, allowed_hosts=[x.strip() for x in self.hosts_input.text().split(",") if x.strip()],
                terms_url=self.terms_input.text().strip() or None, seed_urls=[x.strip() for x in self.pages_input.text().split(",") if x.strip()])
            from .planning import plan_research
            selected = set(plan_research(context, self._intent(), secrets=self.secrets, state=self.state_dir)["selected"])
        except ValueError:
            selected = set()
        for index in range(self.source_list.count()):
            item = self.source_list.item(index)
            item.setCheckState(Qt.CheckState.Checked if item.data(Qt.ItemDataRole.UserRole) in selected else Qt.CheckState.Unchecked)
        self._refresh_coverage()

    def _refresh_sources(self, *_):
        if not hasattr(self, "source_list"):
            return
        kind = self.type_combo.currentText()
        if kind == "auto":
            kind = detect_type(self.query_input.text())
        self.detected_label.setText(f"Selected input type: {kind}. Auto detection is a suggestion; you can override it.")
        selected = {self.source_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.source_list.count())
                    if self.source_list.item(i).checkState() == Qt.CheckState.Checked}
        old_kind = getattr(self, "_source_kind", None)
        self._source_kind = kind
        self.source_list.clear()
        data = inventory(credentials=self.secrets, health=self.store.source_health(cached=True))
        for item in data:
            if kind not in item["inputs"]:
                continue
            row = QListWidgetItem(f"{item['name']} · {item['setup']} · {item['description']}")
            row.setData(Qt.ItemDataRole.UserRole, item["name"])
            row.setFlags(row.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            default = modules()[item["name"]].spec.default_enabled
            row.setCheckState(Qt.CheckState.Checked if (item["name"] in selected if old_kind == kind else default) else Qt.CheckState.Unchecked)
            self.source_list.addItem(row)
        if hasattr(self, "catalog_table"):
            PhoneWindow._fill_table(self.catalog_table, [[row["name"], row["mode"] + " / " + row.get("access", "local"), row["setup"],
                ((row["last_run"]["status"] + " · " + row["last_run"]["at"][:19]) if row.get("last_run") else "not run in a saved case")]
                for row in data])
        self._sync_guided_selection()

    def _refresh_cases(self, selected=None):
        prior = selected or self.case_combo.currentData()
        self.case_combo.blockSignals(True)
        self.case_combo.clear()
        self.case_combo.addItem("Choose a case, or create one when running", None)
        for row in self.store.list():
            self.case_combo.addItem(f"{row['title']} · {row['runs']} runs", row["id"])
        index = self.case_combo.findData(prior)
        self.case_combo.setCurrentIndex(max(0, index))
        self.case_combo.blockSignals(False)
        self._refresh_case()
        self._refresh_plans()

    def _create_case(self):
        self._guard(lambda: self._refresh_cases(self.store.create(self.case_title.text())))

    def _guard(self, operation):
        try:
            return operation()
        except (ValueError, OSError) as exc:
            self.message.setText(str(exc))
        except Exception as exc:
            self.message.setText(f"Operation failed ({type(exc).__name__}). Check local storage and installed extras.")

    def _browse(self):
        path, _ = QFileDialog.getOpenFileName(self, "Choose an authorized export or document")
        if path:
            self.file_input.setText(path)

    def build_request(self):
        if not self.authorized_check.isChecked():
            raise ValueError("Confirm authorization for this investigation before running")
        if len(self.purpose_input.text().strip()) < 8:
            self.tabs.setCurrentIndex(0)
            self.investigation_scroll.ensureWidgetVisible(self.purpose_input)
            self.purpose_input.setFocus()
            raise ValueError("Enter your investigation purpose above (at least 8 characters), for example: Authorized domain review.")
        context = make_context(self.query_input.text(), self.type_combo.currentText(), self.purpose_input.text(), True,
            region=self.region_input.text() or None, allowed_hosts=[x.strip() for x in self.hosts_input.text().split(",") if x.strip()],
            terms_url=self.terms_input.text().strip() or None, seed_urls=[x.strip() for x in self.pages_input.text().split(",") if x.strip()],
            max_pages=self.max_pages.value(), max_requests=self.max_requests.value(), preserve_pages=self.snapshot_check.isChecked(),
            search_languages=[v.strip() for v in self.languages_input.text().split(",") if v.strip()],
            search_terms=[v.strip() for v in self.search_terms_input.text().split(";") if v.strip()])
        names = [self.source_list.item(i).data(Qt.ItemDataRole.UserRole) for i in range(self.source_list.count())
                 if self.source_list.item(i).checkState() == Qt.CheckState.Checked]
        mode = self.mode_combo.currentData()
        if mode == "collection" and not names:
            raise ValueError("Select a source for this input type")
        if mode in {"import", "document"} and not Path(self.file_input.text()).is_file():
            raise ValueError("Choose an existing export or document file")
        if mode == "deep_research" and context.input_type != "domain":
            raise ValueError("Deep domain research requires a domain. Use guided broad research for other identifiers.")
        if mode == "collection" and set(names) & PAGE_SOURCES:
            if not context.allowed_hosts or not context.terms_url:
                raise ValueError("Page collectors require exact permitted hosts and a permission reference")
        self._intent()
        if mode in {"research", "deep_research"}:
            from .planning import plan_research
            if not plan_research(context, self._intent(), secrets=self.secrets, state=self.state_dir)["selected"]:
                raise ValueError("No sources are ready for this research plan. Use a local document/import or configure sources.")
        return context, names

    def _submit(self):
        if self._job:
            return
        def begin():
            context, names = self.build_request()
            audit = AuditLog(self.state_dir)
            if not audit.consented():
                audit.accept_policy()
            case_id = self.case_combo.currentData() or self.store.create(self.case_title.text().strip() or "Investigation: " + context.query)
            self._refresh_cases(case_id)
            self._begin(InvestigationWorker(mode=self.mode_combo.currentData(), context=context, source_names=names,
                file=self.file_input.text(), tool=self.import_combo.currentText(), state=self.state_dir, out=self.out_dir,
                case_id=case_id, secrets=self.secrets, language=self.language_input.text() or "eng", intent=self._intent().model_dump(), parent=self))
        self._guard(begin)

    def _demo(self):
        if not self._job:
            self._begin(InvestigationWorker(mode="demo", context=None, source_names=[], file="", tool="",
                state=self.state_dir, out=self.out_dir, case_id=None, secrets={}, parent=self))

    def _begin(self, worker):
        self._job = worker
        self.query_form.setEnabled(False)
        self._activity.clear()
        self.activity_table.setRowCount(0)
        self.activity_table.show()
        self.stop_button.show()
        self.progress.setRange(0, 0)
        self.progress.show()
        self.message.setText("Investigation running. Completed sources appear below; collection can be stopped at any time.")
        worker.activity.connect(self._activity_event)
        worker.completed.connect(self._completed)
        worker.failed.connect(lambda message: self.message.setText(message))
        worker.finished.connect(self._finished)
        worker.start()

    def _completed(self, outcome):
        self._outcome = outcome
        self._refresh_cases(outcome.case_id)
        self._refresh_sources()
        self.tabs.setCurrentIndex(1)
        from .planning import outcome_summary
        self.message.setText("Saved to case. " + outcome_summary(outcome.report))
        self._refresh_assessment()
        if not self._activity:
            self.activity_table.hide()

    def _finished(self):
        job, self._job = self._job, None
        self.query_form.setEnabled(True)
        self.progress.hide()
        self.stop_button.hide()
        self._refresh_jobs()
        if job:
            job.deleteLater()
        if self._closing:
            self.close()

    def _cancel(self):
        if self._job:
            self._job.cancel_event.set()
            self.message.setText("Stopping pending source work; completed sources will be saved.")

    def _refresh_case(self, *_):
        if not hasattr(self, "evidence_table"):
            return
        case_id = self.case_combo.currentData()
        self._graph_entity = None
        if hasattr(self, "followup_rows"):
            self.followup_rows = []
            self._display_followups()
            self.followup_details.clear()
        self._shown = []
        self.run_combo.clear()
        self.evidence_table.setRowCount(0)
        self.details.clear()
        if not case_id:
            self.graph.display({})
            self.case_stats.setText("No case selected.")
            if hasattr(self, "assessment_view"):
                self._refresh_assessment()
            return
        try:
            reports = self.store.reports(case_id)
            rows = self.store.evidence(case_id)
        except (ValueError, OSError) as exc:
            self.case_stats.setText(str(exc))
            return
        for report in reports:
            self.run_combo.addItem(f"{report.created_at.isoformat()[:19]} · {report.context.input_type}: {report.context.query}", report)
        term = self.filter_input.text().casefold().strip()
        self._shown = [row for row in rows if not term or term in (row["finding"].model_dump_json() + json.dumps(row["review"])).casefold()][:5000]
        PhoneWindow._fill_table(self.evidence_table, [[r["finding"].subject.value, r["finding"].relation,
            r["finding"].object.value, r["finding"].source, r["review"]["decision"]] for r in self._shown])
        from .graph_groups import group_graph
        from .review_ledger import current_entries
        self.graph.display(group_graph(correlate([row["finding"] for row in self._shown]), current_entries(self.state_dir, case_id)))
        history = self.store.history(case_id)
        self.case_stats.setText(f"{len(reports)} runs · {len(rows)} unique evidence records · {len(self._shown)} shown · "
            f"{sum(row['changed'] for row in rows)} changed evidence records · {len(history['notes'])} notes. Graph preview: up to 200 entities.")
        if hasattr(self, "assessment_view") and getattr(self, "_assessment_case", None) != case_id:
            self._refresh_assessment()

    def _selected_row(self):
        index = self.evidence_table.currentRow()
        return self._shown[index] if 0 <= index < len(self._shown) else None

    def _inspect(self):
        row = self._selected_row()
        if row:
            f = row["finding"]
            self._graph_entity = (f.object.kind, f.object.value)
            self.details.setPlainText(f"Evidence {f.id}\nConfidence: {f.confidence} · {row['review']['decision']}\n"
                f"First: {row['first_seen'].isoformat()}\nLast: {row['last_seen'].isoformat()}\n"
                f"Origins: {', '.join(row['origins'])}; repeated sightings do not establish independence.\n"
                f"Source: {f.evidence_url}\n\n" + json.dumps(f.metadata, ensure_ascii=False, indent=2))

    def _graph_selected(self, kind, value):
        self._graph_entity = (kind, value)
        self.details.setPlainText(f"Selected {kind}: {value}\nUse selected identifier copies this into the investigation form. No lookup runs automatically.")

    def _graph_evidence(self, identifiers):
        self._graph_entity = None
        wanted = set(identifiers)
        rows = [row for row in self._shown if row["finding"].id in wanted]
        history = self.store.history(self.case_combo.currentData())["reviews"]
        self.details.setPlainText("Supporting observations; source claims require review.\n\n" + "\n\n".join(
            f"[{r['finding'].id}] {r['finding'].subject.value} — {r['finding'].relation} — {r['finding'].object.value}\n"
            f"Source: {r['finding'].evidence_url}\nObserved: {r['finding'].observed_at.isoformat()}\n"
            f"Collector: {r['finding'].source} · Review: {r['review']['decision']}\n"
            f"First seen: {r['first_seen'].isoformat()} · Last seen: {r['last_seen'].isoformat()}\n"
            + json.dumps(r['finding'].metadata, ensure_ascii=False, indent=2)
            + "\nReview history:\n" + ("\n".join(f"{h['created_at']} · {h['decision']} · {h['reason']}"
                for h in history if h["finding_id"] == r["finding"].id) or "No analyst decisions recorded") for r in rows))

    def _pivot(self):
        if self._graph_entity:
            kind, value = self._graph_entity
            if self.type_combo.findText(kind) < 0:
                self.message.setText("This entity type has no direct collection module")
                return
            self.type_combo.setCurrentText(kind)
            self.query_input.setText(value)
            self.mode_combo.setCurrentIndex(0)
            self.authorized_check.setChecked(False)
            self.tabs.setCurrentIndex(0)

    def _load_run(self):
        report = self.run_combo.currentData()
        if report:
            self.type_combo.setCurrentText(report.context.input_type)
            self.languages_input.setText(",".join(report.context.search_languages))
            self.search_terms_input.setText("; ".join(report.context.search_terms))
            self.query_input.setText(report.context.query)
            self.purpose_input.setText(report.context.purpose)
            self.hosts_input.setText(", ".join(report.context.allowed_hosts))
            self.terms_input.setText(report.context.terms_url or "")
            self.pages_input.setText(", ".join(report.context.seed_urls))
            self.authorized_check.setChecked(False)
            self.mode_combo.setCurrentIndex(0)
            failed = {r.module for r in report.results if r.status in {"error", "rate_limited", "cancelled", "skipped"}}
            selected = failed or {r.module for r in report.results}
            for i in range(self.source_list.count()):
                row = self.source_list.item(i)
                row.setCheckState(Qt.CheckState.Checked if row.data(Qt.ItemDataRole.UserRole) in selected else Qt.CheckState.Unchecked)
            self.tabs.setCurrentIndex(0)

    def _review(self):
        row = self._selected_row()
        if row:
            def save():
                self.store.review(self.case_combo.currentData(), row["finding"].id, self.review_combo.currentText(), self.review_reason.text())
                self._refresh_case()
            self._guard(save)

    def _note(self):
        def save():
            self.store.note(self.case_combo.currentData(), self.note_input.text())
            self.note_input.clear()
            self._refresh_case()
        self._guard(save)

    def _open_source(self):
        row = self._selected_row()
        if row:
            url = row["finding"].evidence_url
            if url.startswith("urn:"):
                self.message.setText("This is local document evidence. Its file hash and exact location are shown in the evidence details.")
            else:
                self._guard(lambda: QDesktopServices.openUrl(QUrl(normalize("url", url))))

    def _export_case(self):
        def export():
            report = self.store.combined(self.case_combo.currentData())
            paths = write_report(report, self.out_dir / report.run_id)
            QDesktopServices.openUrl(QUrl.fromLocalFile(str(paths["html"].resolve())))
        self._guard(export)

    def _export_stix(self):
        def export():
            report = self.store.combined(self.case_combo.currentData())
            payload = export_stix(report)
            directory = self.out_dir / report.run_id
            directory.mkdir(parents=True, exist_ok=True)
            path = directory / "opencti.stix.json"
            path.write_text(json.dumps(payload, indent=2), encoding="utf-8")
            self.message.setText("STIX bundle saved: " + str(path.resolve()))
        self._guard(export)

    def _set_key(self):
        def save():
            name, value = self.key_combo.currentText(), self.key_value.text().strip()
            if not value:
                raise ValueError("Enter a credential value")
            if self.persist_key.isChecked():
                save_secret(name, value)
            self.secrets[name] = value
            self.key_value.clear()
            self._refresh_sources()
            self.message.setText("Credential available for subsequent runs" + (" and saved in OS keychain." if self.persist_key.isChecked() else " in this session."))
        self._guard(save)

    def _load_keys(self):
        def load():
            self.secrets.update(load_secrets())
            self._refresh_sources()
            self.message.setText("Loaded available credentials from the OS keychain.")
        self._guard(load)

    def _clear_keys(self):
        self.secrets.clear()
        self.key_value.clear()
        self._refresh_sources()
        self.message.setText("Session credentials cleared. Stored OS-keychain entries are unchanged.")

    def closeEvent(self, event):  # noqa: N802
        if self._job:
            self._closing = True
            self._cancel()
            event.ignore()
            return
        self.secrets.clear()
        self.key_value.clear()
        event.accept()
