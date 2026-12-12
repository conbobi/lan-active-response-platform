import os,asyncio,json
from datetime import datetime,timedelta,timezone
from pathlib import Path
lab=Path(__file__).resolve().parent
os.chdir(lab)
os.environ.update(DEBUG='false',DATABASE_URL=f"sqlite+aiosqlite:///{lab}/trial.db")
from app.core.database import AsyncSessionLocal
from app.models.auth_event import AuthEvent
from app.models.incident import Incident
from app.models.web_access_log import WebAccessLog
from app.services.detection.behavior_evidence import stable_id
async def seed():
    h='web-lab'
    ip='192.0.2.88'
    stamp=datetime.now(timezone.utc)-timedelta(hours=4)
    rid='login-observation-1'
    refs=[stable_id('auth_',h,'flask_web',s) for s in [rid,'b','c','d','e']]
    http_id=stable_id('wlog_',h,rid)
    async with AsyncSessionLocal.begin() as db:
        for ref in refs:
            db.add(AuthEvent(id=ref,agent_id=h,source_ip=ip,service='flask_web',status='failed',count=1,timestamp=stamp))
        db.add(WebAccessLog(id=http_id,agent_id=h,method='POST',path='/login',status_code=200,src_ip=ip,user_agent='Browser',timestamp=stamp,raw_message=json.dumps({'source':'normalized_http','service':'flask_web','request_id':rid})))
        db.add(Incident(id='inc_auth',agent_id=h,title='Repeated login failures',created_at=stamp,updated_at=stamp,risk_score=75,detection_evidence={'behavior':{'source':'auth_events','service':'flask_web','agent_id':h,'source_ip':ip,'classification':'authentication_brute_force','source_event_ids':refs,'evidence_id':'auth_group','request_method':'POST','request_path':'/login','request_id':rid,'http_event_id':http_id}}))
asyncio.run(seed())
from playwright.sync_api import sync_playwright
with sync_playwright() as p:
    b=p.chromium.launch(executable_path='/usr/bin/google-chrome',args=['--disable-dev-shm-usage'])
    pg=b.new_page(locale='vi-VN')
    root='http://127.0.0.1:18761'
    pg.goto(root+'/incidents?id=inc_auth')
    pg.locator('[name=username]').fill('trial-analyst')
    pg.locator('[name=password]').fill((lab/'password').read_text())
    pg.locator('[type=submit]').click()
    pg.wait_for_timeout(1300)
    if not pg.get_by_text('Tạo đề xuất từ bằng chứng',exact=True).count(): pg.goto(root+'/incidents?id=inc_auth')
    pg.get_by_text('Tạo đề xuất từ bằng chứng',exact=True).wait_for()
    pg.wait_for_timeout(550)
    (lab/'auth_response.txt').write_text(pg.locator('body').inner_text())
    print(pg.locator('body').inner_text().split('Ranh giới kiểm soát thực thi')[-1][-2400:],flush=True)
    b.close()
