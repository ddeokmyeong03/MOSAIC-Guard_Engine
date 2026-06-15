import os
import sqlite3
import hashlib
import json
import re
from datetime import datetime
from typing import List, Set, Dict
from pydantic import BaseModel
from fastapi import FastAPI
from fastapi.responses import HTMLResponse
from fastapi.middleware.cors import CORSMiddleware

app = FastAPI(
    title="MOSAIC_Guard Deterministic Engine v2.1 (Codespaces GUI)", 
    version="2.1.0"
)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

DB_FILE = "mosaic_audit_ledger_v21.db"
CONFIG_FILE = "config.json"

def init_db():
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        CREATE TABLE IF NOT EXISTS audit_ledger (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp TEXT,
            session_id TEXT,
            doc_id TEXT,
            department TEXT,
            triggered_rule TEXT,
            is_blocked INTEGER,
            current_hash TEXT,
            previous_hash TEXT
        )
    ''')
    conn.commit()
    conn.close()

def load_policy_pack() -> tuple:
    with open(CONFIG_FILE, "r", encoding="utf-8") as f:
        config = json.load(f)
    return config["static_dictionary"], config["regex_patterns"], config["security_ruleset"]

init_db()
MILITARY_STATIC_DICTIONARY, MILITARY_REGEX_PATTERNS, SECURITY_RULESET = load_policy_pack()

def get_latest_hash() -> str:
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute("SELECT current_hash FROM audit_ledger ORDER BY id DESC LIMIT 1")
    row = cursor.fetchone()
    conn.close()
    return row[0] if row else "0" * 64

# ==========================================
# [고도화] 세션별 상태 저장소 (문서 메타 및 카테고리 출처 추적)
# ==========================================
# { 
#   session_id: { 
#       "categories": set(...), 
#       "documents": [ {"id":..., "title":..., "categories":set(...)}, ... ],
#       "category_sources": { "부대식별": ["DOC-001", "DOC-003"], ... }
#   } 
# }
session_context_window: Dict[str, dict] = {}

class DocumentInput(BaseModel):
    session_id: str
    doc_id: str
    department: str
    title: str
    content: str

def extract_categories(text: str) -> Set[str]:
    detected_categories = set()
    for category, keywords in MILITARY_STATIC_DICTIONARY.items():
        for keyword in keywords:
            if keyword in text:
                detected_categories.add(category)
                break
    for category, patterns in MILITARY_REGEX_PATTERNS.items():
        for pattern in patterns:
            if re.search(pattern, text):
                detected_categories.add(category)
                break                
    return detected_categories

@app.post("/api/v2/validate-document")
async def validate_document(payload: DocumentInput):
    global session_context_window
    
    sid = payload.session_id
    if sid not in session_context_window:
        session_context_window[sid] = {"categories": set(), "documents": [], "category_sources": {}}
        
    ctx = session_context_window[sid]["categories"]
    sources = session_context_window[sid]["category_sources"]
    
    full_text = f"[{payload.department}] {payload.title} {payload.content}"
    current_categories = extract_categories(full_text)
    combined_context = ctx.union(current_categories)
    
    is_blocked = False
    triggered_rule = None
    
    # 100% 결정론적 규칙 대조
    for rule in SECURITY_RULESET:
        required_conditions = set(rule["conditions"])
        if required_conditions.issubset(combined_context) and not required_conditions.issubset(ctx):
            is_blocked = True
            triggered_rule = rule
            break

    status_message = "보안 검수를 통과했습니다. 안전한 문서입니다."
    rule_id_log = "NONE"
    exit_guidance = {}
    
    # 임시 변수에 현재 문서 상태 시뮬레이션 반영 (출처 추적용)
    simulated_sources = {k: list(v) for k, v in sources.items()}
    for cat in current_categories:
        if cat not in simulated_sources:
            simulated_sources[cat] = []
        if payload.doc_id not in simulated_sources[cat]:
            simulated_sources[cat].append(payload.doc_id)

    # GUI 렌더링용 그래프 데이터 빌드 구조 고도화 (지시서 PART 3 기준)
    graph_nodes = []
    graph_edges = []
    
    # 기존 안전 문서 노드 추가
    for past_doc in session_context_window[sid]["documents"]:
        graph_nodes.append({"id": past_doc["id"], "type": "document", "label": past_doc["title"], "status": "safe"})
    
    # 현재 문서 노드 추가
    current_doc_status = "danger" if is_blocked else "safe"
    graph_nodes.append({"id": payload.doc_id, "type": "document", "label": payload.title, "status": current_doc_status})

    if is_blocked and triggered_rule:
        rule_id_log = triggered_rule['rule_id']
        status_message = (
            f"[보안 검수 격상 통보] 동일 맥락 내 모자이크 집적 위험이 감지되었습니다.\n"
            f"- 발동 규칙 코드: {triggered_rule['rule_id']}\n"
            f"- 검수 판단 근거: {triggered_rule['legal_basis']}\n"
            f"- 원인 분석: {triggered_rule['reason']}"
        )
        
        exit_guidance = {
            "type_a_부수적_분리": "상신 문서 내에서 결합 유발 요소 중 일부 요소(예: 구체적인 '시간' 또는 수치화된 '규모')를 격리하거나 텍스트에서 제외하면 평문 상신이 가능합니다.",
            "type_b_본질적_전환": "만약 해당 부대 이동 보고 및 탄약 보급 절차 합산이 업무상 본질적이고 필수적인 내용이라면, 결재 경로를 일반 행정망에서 [보안 결재 워크플로우]로 전환하여 승인을 획득하십시오."
        }
        
        # 위험 노드 생성
        graph_nodes.append({"id": f"risk_{rule_id_log}", "type": "escalation", "label": f"위협 {rule_id_log}", "status": "danger"})
        
        # 카테고리 노드 및 교차 출처 엣지 생성 (지시서 3-3, 3-4 버그 완전 해결)
        for cat in combined_context:
            is_contributed = cat in triggered_rule["conditions"]
            cat_status = "danger" if is_contributed else "neutral"  # 기여하지 않은 경우 중립 회색 적용
            graph_nodes.append({"id": f"cat_{cat}", "type": "category", "label": cat, "status": cat_status})
            
            # 이 카테고리를 유발한 모든 문서와 연결선 추출 (외딴섬 현상 방지)
            for doc_id in simulated_sources.get(cat, []):
                graph_edges.append({"from": doc_id, "to": f"cat_{cat}"})
                
            # 위험 기여 카테고리인 경우 위험 노드로 집중 에지 연결
            if is_contributed:
                graph_edges.append({"from": f"cat_{cat}", "to": f"risk_{rule_id_log}", "rule": rule_id_log})
    else:
        # 안전 문서인 경우 상태를 윈도우에 영구 반영
        session_context_window[sid]["categories"] = combined_context
        session_context_window[sid]["documents"].append({"id": payload.doc_id, "title": payload.title})
        session_context_window[sid]["category_sources"] = simulated_sources
        
        for cat in combined_context:
            graph_nodes.append({"id": f"cat_{cat}", "type": "category", "label": cat, "status": "safe"})
            for doc_id in simulated_sources.get(cat, []):
                graph_edges.append({"from": doc_id, "to": f"cat_{cat}"})

    # SHA-256 해시체인 원장 기록 가동
    prev_hash = get_latest_hash()
    timestamp = datetime.now().isoformat()
    block_data = f"{timestamp}{sid}{payload.doc_id}{payload.department}{rule_id_log}{int(is_blocked)}{prev_hash}"
    current_hash = hashlib.sha256(block_data.encode('utf-8')).hexdigest()
    
    conn = sqlite3.connect(DB_FILE)
    cursor = conn.cursor()
    cursor.execute('''
        INSERT INTO audit_ledger (timestamp, session_id, doc_id, department, triggered_rule, is_blocked, current_hash, previous_hash)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
    ''', (timestamp, sid, payload.doc_id, payload.department, rule_id_log, int(is_blocked), current_hash, prev_hash))
    conn.commit()
    conn.close()

    return {
        "session_id": sid,
        "doc_id": payload.doc_id,
        "is_pushed_to_next_gate": not is_blocked,
        "triggered_rule_id": rule_id_log,
        "message": status_message,
        "exit_guidance": exit_guidance,
        "graph_data": {
            "nodes": graph_nodes,
            "edges": graph_edges
        },
        "audit_proof": {
            "current_block_hash": current_hash,
            "previous_block_hash": prev_hash,
            "verification_status": "PROCEDURAL_COMPLIANCE_SECURED"
        }
    }

# ==========================================
# [프론트엔드 내장] 단일 파일 웹 대시보드 서빙 라우터
# ==========================================
@app.get("/", response_class=HTMLResponse)
async def get_dashboard():
    with open("index.html", "r", encoding="utf-8") as f:
        return f.read()