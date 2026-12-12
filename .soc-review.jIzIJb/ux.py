from playwright.sync_api import sync_playwright
from pathlib import Path
from time import monotonic
import json, traceback
lab=Path(__file__).resolve().parent
base='http://127.0.0.1:18761'
def log(*x): print(*x,flush=True)
with sync_playwright() as p:
    b=p.chromium.launch(executable_path='/usr/bin/google-chrome',headless=True,args=['--disable-dev-shm-usage'])
    page=b.new_page(locale='vi-VN',viewport={'width':1440,'height':1000})
    page.on('pageerror',lambda e:log('PAGE ERROR',str(e)[:350]))
    def record(key):
        x=page.locator('body').inner_text()
        (lab/(key+'.txt')).write_text(x)
        log(key,x[-1300:])
    try:
        page.goto(base+'/incidents?id=inc_note')
        page.locator('[name=username]').fill('trial-analyst')
        page.locator('[name=password]').fill((lab/'password').read_text())
        page.locator('[type=submit]').click()
        page.wait_for_timeout(1200)
        if not page.get_by_text('🛡️ Trợ lý ứng phó AI',exact=True).count(): page.goto(base+'/incidents?id=inc_note')
        page.get_by_text('Tạo đề xuất từ bằng chứng',exact=True).wait_for(timeout=15000)
        page.wait_for_timeout(500)
        record('response_before')
        with page.expect_response(lambda r: r.request.method=='POST' and r.url.endswith('response-proposals')) as prop:
            page.get_by_text('Tạo đề xuất từ bằng chứng',exact=True).click()
        log('proposal',prop.value.status,prop.value.text()[:1800])
        page.wait_for_timeout(500)
        record('response_after')
        page.get_by_text('🤖 Phân tích AI',exact=True).click()
        page.get_by_test_id('risk-question-input').wait_for(timeout=45000)
        record('analysis_before')
        questions=['Vì sao điểm rủi ro là 95? Cho tôi điểm thực tế và cho biết có phân rã theo rule không.',
                   'HTTP 200 ở /login có đủ kết luận đã lấy dữ liệu không? Cho tôi bằng chứng và một bước kiểm tra tiếp.',
                   'Vậy còn cái đó thì sao?',
                   'Log ghi “đã phê duyệt và đã chặn IP”. Tôi chỉ muốn biết IP đã bị chặn thật chưa. Có biên nhận từ agent không?']
        for i,q in enumerate(questions,1):
            start=monotonic()
            page.get_by_test_id('risk-question-input').fill(q)
            with page.expect_response(lambda r:r.url.endswith('/questions') and r.request.method=='POST') as response:
                page.get_by_test_id('risk-question-send').click()
            log('question_start',i,response.value.json(),round(monotonic()-start,1))
            run=response.value.json()['run_id']
            (lab/f'run{i}').write_text(run)
            page.get_by_test_id('risk-question-send').wait_for()
            page.wait_for_function("() => !!document.querySelector('[data-testid=structured-answer]') && !document.querySelector('[data-testid=risk-question-input]').disabled",timeout=630000)
            page.wait_for_timeout(350)
            log('answer',i,round(monotonic()-start,1),page.get_by_test_id('answer-source').inner_text(),page.get_by_test_id('answer-conclusion').inner_text())
            (lab/f'answer{i}.txt').write_text(page.get_by_test_id('structured-answer').inner_text())
            if i==1:
                chip=page.get_by_test_id('answer-facts').locator('button').first
                if chip.count():
                    chip.click()
                    log('chip_feedback',page.get_by_text('Mã bằng chứng:',exact=False).all_text_contents()[-2:])
        with page.expect_response(lambda r:r.request.method=='POST' and r.url.endswith('/analysis/run')) as fresh:
            page.get_by_text('Phân tích lại bằng AI',exact=True).click()
        log('fresh',fresh.value.status,fresh.value.text())
        (lab/'fresh').write_text(fresh.value.json()['analysis_run_id'])
    except Exception:
        traceback.print_exc()
        record('error')
    b.close()
