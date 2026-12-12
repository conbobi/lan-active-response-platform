from pathlib import Path
import requests,time,sqlite3
lab=Path(__file__).resolve().parent
url='http://127.0.0.1:18761/api/v1'
s=requests.Session()
def login():
    r=s.post(url+'/auth/login',json={'username':'trial-analyst','password':(lab/'password').read_text()},timeout=5)
    r.raise_for_status()
    s.headers.update(Authorization='Bearer '+r.json()['access_token'])
login()
for key in ['base','note']:
    data=s.get(url+f'/incidents/inc_{key}/response-proposals',timeout=10).json()
    inv=data['investigation']
    print(key, inv['classification'],inv['observed_facts'], [(p['action_type']) for p in inv['recommended_responses']], 'can_execute=',data['can_execute'],flush=True)
while not (lab/'fresh').exists():
    if (lab/'error.txt').exists(): break
    time.sleep(3)
if (lab/'fresh').exists():
    with sqlite3.connect(lab/'trial.db') as conn:
        run=(lab/'fresh').read_text()
        for _ in range(310):
            status=conn.execute('select status from ai_analysis_runs where id=?',(run,)).fetchone()[0]
            if status not in ['CREATED','RUNNING']: break
            time.sleep(2)
        print('fresh status',status,flush=True)
login()
t=time.monotonic()
r=s.post(url+'/incidents/inc_base/response-proposals',json={'model_review':True},timeout=40)
j=r.json()
print('explicit model review',round(time.monotonic()-t,2),r.status_code,{k:j.get(k) for k in ['recommendation_source','status','action_type','outcome_code']},flush=True)
