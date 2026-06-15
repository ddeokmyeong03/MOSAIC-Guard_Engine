import sys
import json
import hashlib
import re
from datetime import datetime
from PyQt6.QtWidgets import (QApplication, QMainWindow, QWidget, QHBoxLayout, 
                             QVBoxLayout, QPushButton, QLabel, QStackedWidget, 
                             QFrame, QTextEdit)
from PyQt6.QtCore import Qt, QUrl
from PyQt6.QtWebEngineCore import QWebEngineSettings
from PyQt6.QtWebEngineWidgets import QWebEngineView

# ==========================================
# [LAYER 1] 가변 정책 백엔드 엔진 내부 이식
# ==========================================
MILITARY_STATIC_DICTIONARY = {
    "부대식별": ["합참", "합동참모본부", "육군본부", "해군본부", "공군본부"],
    "위치": ["전방 거점", "작전지역", "DMZ", "서해 NLL", "대전 전산실"],
    "장비": ["K-2 소총", "탄약", "유류", "험비", "K-9 자주포", "현무 미사일"],
    "활동": ["전입", "부대 이동", "보급 청구", "출장", "연합 훈련", "작전 상신"]
}

MILITARY_REGEX_PATTERNS = {
    "시간": [r"\d{1,2}월\s?\d{1,2}일", r"\d{2}/\\d{2}", r"작전\s?당일", r"D-\d+"],
    "부대식별": [r"\d+사단", r"제\d+보병사단", r"\d+여단", r"제\d+공수여단"],
    "규모": [r"\d+\s*명", r"\d+\s*개\s*(대대|연대|중대)", r"대대급", r"연대급", r"\d+\s*대"]
}

SECURITY_RULESET = [{
    "rule_id": "R-07",
    "conditions": ["부대식별", "규모", "위치", "시간"],
    "severity": "2단계 격상 (제한/차단)",
    "legal_basis": "군사기밀보호법 및 관련 보안 규정(기밀의 분류 지침)",
    "reason": "개별 부대명, 이동 규모, 특정 일시, 행선지는 평문이나, 동일 맥락 내 시계열 결합 시 특정 부대의 대규모 전방 전개 작전 계획이 직관적으로 유추됨."
}]

# 프리셋 데이터 정의
PRESETS = {
    1: {"session_id": "SESSION-2026-A", "doc_id": "DOC-001", "department": "인사과", "title": "신임 장병 부대 배치 계획", "content": "제1보병사단 전방 거점에 신임 장병 500명 전입 예정 완료."},
    2: {"session_id": "SESSION-2026-B", "doc_id": "DOC-002", "department": "군수과", "title": "정기 부대 물품 신청", "content": "행정 소요 처리를 위해 대전 전산실에 소요 물품 즉시 보급 청구."},
    3: {"session_id": "SESSION-2026-A", "doc_id": "DOC-003", "department": "작전군수과", "title": "전방 지원 장비 보급 수송 계획", "content": "7월 1일 작전지역으로 험비 20대 분량 탄약 수송 요망."}
}

# ==========================================
# [LAYER 2] 데스크톱 가상 메모리 상태 관리 상태 기계
# ==========================================
session_context = {"categories": set(), "documents": [], "category_sources": {}}

def extract_categories(text: str) -> set:
    detected = set()
    for cat, kws in MILITARY_STATIC_DICTIONARY.items():
        for kw in kws:
            if kw in text: detected.add(cat); break
    for cat, ptns in MILITARY_REGEX_PATTERNS.items():
        for ptn in ptns:
            if re.search(ptn, text): detected.add(cat); break
    return detected

def process_document(payload: dict) -> dict:
    global session_context
    sid = payload["session_id"]
    ctx = session_context["categories"]
    sources = session_context["category_sources"]
    
    full_text = f"[{payload['department']}] {payload['title']} {payload['content']}"
    current_cats = extract_categories(full_text)
    combined = ctx.union(current_cats)
    
    is_blocked = False
    triggered_rule = None
    
    for rule in SECURITY_RULESET:
        req = set(rule["conditions"])
        if req.issubset(combined) and not req.issubset(ctx):
            is_blocked = True
            triggered_rule = rule
            break
            
    simulated_sources = {k: list(v) for k, v in sources.items()}
    for cat in current_cats:
        if cat not in simulated_sources: simulated_sources[cat] = []
        if payload["doc_id"] not in simulated_sources[cat]: simulated_sources[cat].append(payload["doc_id"])
        
    graph_nodes = []
    graph_edges = []
    
    for past in session_context["documents"]:
        graph_nodes.append({"id": past["id"], "type": "document", "label": past["title"], "status": "safe"})
    graph_nodes.append({"id": payload["doc_id"], "type": "document", "label": payload["title"], "status": "danger" if is_blocked else "safe"})
    
    if is_blocked and triggered_rule:
        graph_nodes.append({"id": f"risk_{triggered_rule['rule_id']}", "type": "escalation", "label": f"위협 {triggered_rule['rule_id']}", "status": "danger"})
        for cat in combined:
            is_contrib = cat in triggered_rule["conditions"]
            graph_nodes.append({"id": f"cat_{cat}", "type": "category", "label": cat, "status": "danger" if is_contrib else "neutral"})
            for d_id in simulated_sources.get(cat, []):
                graph_edges.append({"from": d_id, "to": f"cat_{cat}"})
            if is_contrib:
                graph_edges.append({"from": f"cat_{cat}", "to": f"risk_{triggered_rule['rule_id']}", "rule": triggered_rule['rule_id']})
    else:
        session_context["categories"] = combined
        session_context["documents"].append({"id": payload["doc_id"], "title": payload["title"]})
        session_context["category_sources"] = simulated_sources
        for cat in combined:
            graph_nodes.append({"id": f"cat_{cat}", "type": "category", "label": cat, "status": "safe"})
            for d_id in simulated_sources.get(cat, []):
                graph_edges.append({"from": d_id, "to": f"cat_{cat}"})
                
    # 증적용 임시 해시체인 생성
    timestamp = datetime.now().isoformat()
    h_data = f"{timestamp}{sid}{payload['doc_id']}{is_blocked}"
    curr_hash = hashlib.sha256(h_data.encode('utf-8')).hexdigest()
    
    return {
        "is_pushed": not is_blocked,
        "rule_id": triggered_rule["rule_id"] if is_blocked else "NONE",
        "basis": triggered_rule["legal_basis"] if is_blocked else "보안 규정 미위반",
        "reason": triggered_rule["reason"] if is_blocked else "안전 문서 검수 통과",
        "exit_a": "상신 문서 내에서 '시간' 혹은 수치화된 '규모' 정보를 격리 제외하면 평문 상신이 가능합니다." if is_blocked else "-",
        "exit_b": "해당 업무 합산이 작전상 필수적인 내용이라면, 결재 경로를 일반 행정망에서 [보안 결재 워크플로우]로 전환하십시오." if is_blocked else "-",
        "graph_data": {"nodes": graph_nodes, "edges": graph_edges},
        "hash": curr_hash
    }

# ==========================================
# [LAYER 3] PyQt6 데스크톱 독립 윈도우 UI 메인 프레임
# ==========================================
class MosaicGuardApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("MOSAIC-Guard 독립 제어 관제 콘솔 v2.1")
        self.resize(1280, 720)
        self.setStyleSheet("background-color: #000905; color: #D8E8DB;")
        self.init_ui()
        
    def init_ui(self):
        main_widget = QWidget()
        self.setCentralWidget(main_widget)
        main_layout = QVBoxLayout(main_widget)
        main_layout.setContentsMargins(0, 0, 0, 0)
        main_layout.setSpacing(0)
        
        # 1. 상단 툴바 / 탑바 구성
        top_bar = QFrame()
        top_bar.setStyleSheet("background-color: #0C1712; border-bottom: 1px solid #1A2620; min-height: 50px; max-height: 50px;")
        top_layout = QHBoxLayout(top_bar)
        top_layout.setContentsMargins(15, 0, 15, 0)
        
        logo = QLabel("MOSAIC-Guard | 🖥️ ON-PREMISE DESKTOP")
        logo.setStyleSheet("font-weight: bold; color: #8BBB94; font-size: 14px;")
        top_layout.addWidget(logo)
        
        top_layout.addStretch()
        
        # ★ 지시서 핵심: 화면 전환을 유도할 상단 제어 버튼 2종
        self.btn_tab_status = QPushButton("📊 실시간 판정 상태")
        self.btn_tab_network = QPushButton("🌐 네트워크 노드 맵")
        
        tab_btn_style = """
            QPushButton { background-color: #13201A; border: 1px solid #1A2620; border-radius: 4px; padding: 6px 16px; font-weight: bold; color: #8BBB94; }
            QPushButton:hover { background-color: #004225; color: #A9D4B4; }
            QPushButton:checked { background-color: #004225; color: #white; border: 1px solid #8BBB94; }
        """
        self.btn_tab_status.setStyleSheet(tab_btn_style)
        self.btn_tab_network.setStyleSheet(tab_btn_style)
        self.btn_tab_status.setCheckable(True)
        self.btn_tab_network.setCheckable(True)
        self.btn_tab_status.setChecked(True)
        
        top_layout.addWidget(self.btn_tab_status)
        top_layout.addWidget(self.btn_tab_network)
        main_layout.addWidget(top_bar)
        
        # 2. 하단 본문 레이아웃 (좌측 고정 프리셋 + 우측 스택 웹뷰 분리 구조)
        body_frame = QWidget()
        body_layout = QHBoxLayout(body_frame)
        body_layout.setContentsMargins(0,0,0,0)
        body_layout.setSpacing(0)
        
        # [Left Panel - 20%] 프리셋 문서 선택 창 고정
        left_panel = QFrame()
        left_panel.setStyleSheet("background-color: #0C1712; border-right: 1px solid #1A2620; max-width: 260px; min-width: 260px;")
        left_layout = QVBoxLayout(left_panel)
        left_layout.setContentsMargins(15, 15, 15, 15)
        
        left_title = QLabel("시연용 가상 프리셋")
        left_title.setStyleSheet("font-weight: bold; color: #8BBB94; font-size: 12px; margin-bottom: 10px;")
        left_layout.addWidget(left_title)
        
        # 프리셋 가상 카드 버튼 마운트
        self.btn_p1 = QPushButton("DOC-001 (인사과)\n신임 장병 부대 배치")
        self.btn_p2 = QPushButton("DOC-002 (군수과)\n정기 부대 물품 신청")
        self.btn_p3 = QPushButton("DOC-003 (작전군수과)\n전방 지원 장비 보급")
        
        preset_style = """
            QPushButton { text-align: left; background-color: #000905; border: 1px solid #1A2620; border-radius: 4px; padding: 10px; font-size: 11px; color: #D8E8DB; line-height: 1.4; }
            QPushButton:hover { background-color: #13201A; border: 1px solid #8BBB94; }
            QPushButton:disabled { opacity: 0.3; }
        """
        self.btn_p1.setStyleSheet(preset_style)
        self.btn_p2.setStyleSheet(preset_style)
        self.btn_p3.setStyleSheet(preset_style)
        self.btn_p2.setEnabled(False)
        self.btn_p3.setEnabled(False)
        
        left_layout.addWidget(self.btn_p1)
        left_layout.addWidget(self.btn_p2)
        left_layout.addWidget(self.btn_p3)
        left_layout.addStretch()
        
        caption = QLabel("● 가상 데이터 데모 모드")
        caption.setStyleSheet("color: #5A6B60; font-size: 10px; font-weight: bold;")
        left_layout.addWidget(caption)
        
        body_layout.addWidget(left_panel)
        
        # [Right Center Stack Panel - 80%] 핵심 분리 구조
        self.page_stack = QStackedWidget()
        
        # PAGE 1: 실시간 판정 상태 대시보드 페널
        self.page_status = QWidget()
        self.page_status.setStyleSheet("background-color: #000905;")
        status_layout = QVBoxLayout(self.page_status)
        status_layout.setContentsMargins(30, 30, 30, 30)
        
        self.lbl_gate = QLabel("문서를 선택하여 상신해 주십시오")
        self.lbl_gate.setStyleSheet("font-size: 18px; font-weight: bold; background-color: #0C1712; padding: 20px; border-radius: 6px; text-align: center; border: 1px solid #1A2620; color: #8BBB94;")
        self.lbl_gate.setAlignment(Qt.AlignmentFlag.AlignCenter)
        status_layout.addWidget(self.lbl_gate)
        
        self.txt_result = QTextEdit()
        self.txt_result.setReadOnly(True)
        self.txt_result.setStyleSheet("background-color: #0C1712; border: 1px solid #1A2620; border-radius: 4px; padding: 15px; font-size: 12px; color: #D8E8DB; font-family: 'Pretendard';")
        status_layout.addWidget(self.txt_result)
        
        self.page_stack.addWidget(self.page_status)
        
        # PAGE 2: 독립 윈도우 내장형 vis.js 네트워크 캔버스 페널
        self.page_network = QWidget()
        net_layout = QVBoxLayout(self.page_network)
        net_layout.setContentsMargins(0,0,0,0)
        
        self.web_view = QWebEngineView()
        self.web_view.settings().setAttribute(QWebEngineSettings.WebAttribute.LocalContentCanAccessRemoteUrls, True)
        net_layout.addWidget(self.web_view)
        
        self.page_stack.addWidget(self.page_network)
        body_layout.addWidget(self.page_stack)
        main_layout.addWidget(body_frame)
        
        # 이벤트 커넥션 슬롯 바인딩
        self.btn_tab_status.clicked.connect(self.switch_tab_status)
        self.btn_tab_network.clicked.connect(self.switch_tab_network)
        self.btn_p1.clicked.connect(lambda: self.execute_engine(1))
        self.btn_p2.clicked.connect(lambda: self.execute_engine(2))
        self.btn_p3.clicked.connect(lambda: self.execute_engine(3))
        
    def switch_tab_status(self):
        self.btn_tab_status.setChecked(True)
        self.btn_tab_network.setChecked(False)
        self.page_stack.setCurrentIndex(0)
        
    def switch_tab_network(self):
        self.btn_tab_status.setChecked(False)
        self.btn_tab_network.setChecked(True)
        self.page_stack.setCurrentIndex(1)
        
    def execute_engine(self, preset_id):
        res = process_document(PRESETS[preset_id])
        
        # 1. 실시간 판정 패널 텍스트 렌더링 업데이트
        if res["is_pushed"]:
            self.lbl_gate.setText("✅ 일반 행정 검수 완벽 통과 (안전 상태)")
            self.lbl_gate.setStyleSheet("font-size: 18px; font-weight: bold; background-color: #004225; padding: 20px; border-radius: 6px; color: #A9D4B4; border: 1px solid #8BBB94;")
        else:
            self.lbl_gate.setText("⚠️ 모자이크 보안 위협 감지: 평문 차단 및 격상 조치")
            self.lbl_gate.setStyleSheet("font-size: 18px; font-weight: bold; background-color: #D90024; padding: 20px; border-radius: 6px; color: white;")
            
        report = f"""■ 발동 보안 규칙 코드: {res['rule_id']}
■ 통제 근거 조항: {res['basis']}

■ 상세 규칙 엔진 판정 분석 원인 보고서:
{res['reason']}

============================================================
■ 적법 절차 보조 증적 (Exit Guidance 제언 시스템):
 - Type A (부수적 요소 분리): {res['exit_a']}
 - Type B (통로 전환 가이드): {res['exit_b']}
============================================================
■ 적법 절차 감사 원장 암호화 블록 해시 추적 코드 (SHA-256):
 {res['hash']} [PROCEDURAL_COMPLIANCE_SECURED]
"""
        self.txt_result.setText(report)
        
        # 프리셋 버튼 활성화 상태 전이 제어
        if preset_id == 1: self.btn_p2.setEnabled(True)
        elif preset_id == 2: self.btn_p3.setEnabled(True)
        
        # 2. 독립 네트워크 페이지 데이터 실시간 드로잉 업데이트
        self.update_network_canvas(res["graph_data"])
        
    def update_network_canvas(self, graph_data):
        # vis.js 템플릿 스트링을 주입하여 동적으로 노드를 생성하는 임시 HTML 빌드
        nodes = []
        for n in graph_data["nodes"]:
            style = {"id": n["id"], "label": n["label"]}
            if n["type"] == "document":
                style["shape"] = "box"
                style["color"] = {"background": "#000905", "border": "#D90024"} if n["status"] == "danger" else {"background": "#0C1712", "border": "#1A4D7A"}
            elif n["type"] == "category":
                style["shape"] = "box"
                if n["status"] == "danger": style["color"] = {"background": "#D90024", "border": "#D90024"}
                elif n["status"] == "neutral": style["color"] = {"background": "#5A6B60", "border": "#5A6B60"}
                else: style["color"] = {"background": "#1A4D7A", "border": "#1A4D7A"}
            elif n["type"] == "escalation":
                style["shape"] = "diamond"
                style["color"] = {"background": "#D90024", "border": "#D90024"}
                style["size"] = 28
            nodes.append(style)
            
        edges = []
        for e in graph_data["edges"]:
            edges.append({
                "from": e["from"],
                "to": e["to"],
                "color": {"color": "#D90024"} if "rule" in e else {"color": "#8BBB94"},
                "arrows": "to" if "rule" in e else ""
            })
            
        html_content = f"""
        <!DOCTYPE html>
        <html>
        <head>
            <script type="text/javascript" src="https://unpkg.com/vis-network/standalone/umd/vis-network.min.js"></script>
            <style>
                body {{ background-color: #000905; margin: 0; overflow: hidden; }}
                #network {{ width: 100vw; height: 100vh; }}
            </style>
        </head>
        <body>
            <div id="network"></div>
            <script>
                var container = document.getElementById('network');
                var data = {{
                    nodes: new vis.DataSet({json.dumps(nodes)}),
                    edges: new vis.DataSet({json.dumps(edges)})
                }};
                var options = {{
                    nodes: {{ font: {{ color: '#D8E8DB', size: 13, face: 'Arial' }}, borderWidth: 2 }},
                    physics: {{ enabled: true, solver: 'repulsion', repulsion: {{ nodeDistance: 130 }} }}
                }};
                var network = new vis.Network(container, data, options);
            </script>
        </body>
        </html>
        """
        self.web_view.setHtml(html_content)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    ex = MosaicGuardApp()
    ex.show()
    sys.exit(app.exec())