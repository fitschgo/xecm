"""Tests without a Content Server: the library talks to a small local HTTP server which answers like Content Server, OTDS and an API gateway.

    python -m unittest discover -s tests -v
"""
import base64
import io
import json
import logging
import os
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', 'src'))

import requests  # noqa: E402
import xecm  # noqa: E402

USER, PASSWORD = 'unit-user', 'pw-S3cret+/=&x'
CLIENT_ID, CLIENT_SECRET = 'unit-client', 'client-S3cret~9'
APIM_CLIENT_ID, APIM_CLIENT_SECRET = 'gateway-client', 'gateway-S3cret'
OTCS_TICKET = 'OTCS+ticket/0123456789abcdef=='
OTDS_TICKET = '*OTDSSSO*unitTicket0123456789'
OTDS_CLIENT_TICKET = '*OTDSSSO*clientTicket9876543210'
BEARER_TOKEN = 'eyJhbGciOiJ.unit.bearer-token'
APIM_TOKEN = 'eyJhbGciOiJ.unit.gateway-token'
SECRETS = [PASSWORD, CLIENT_SECRET, APIM_CLIENT_SECRET, OTCS_TICKET, OTDS_TICKET, OTDS_CLIENT_TICKET, BEARER_TOKEN, APIM_TOKEN,
           base64.b64encode(f'{CLIENT_ID}:{CLIENT_SECRET}'.encode()).decode(), urllib.parse.quote_plus(PASSWORD)]
CONTENT = b'content of the document \x00\x01\x02' * 500


def lr_page(title: str, content: str) -> str:
    """ A page of the classic UI as Content Server writes it - reduced to what surrounds the result of a LiveReport. """
    return ('<!DOCTYPE html>\n<HTML lang="en">\n<HEAD>\n<TITLE>' + title + '</TITLE>\n'
            '<SCRIPT>var x = "<TR CLASS=\\"reportColumnHeader\\"><TH>&nbsp;no&nbsp;</TH></TR>"; function goReturn() { history.back(); }</SCRIPT>\n'
            '<STYLE>.reportColumnHeader { color: red; }</STYLE>\n</HEAD>\n<BODY>\n'
            '<TABLE CLASS="pageBody tightTable"><TR><TD>\n<TABLE CLASS="mastheadTable"><TR><TD STYLE="width: 100%;"></TD></TR></TABLE>\n'
            '<h1 ID="page-title-text">LiveReport:&nbsp;' + title + '</h1>\n' + content +
            '\n<footer role="contentinfo"><a href="/otcs/cs.exe?func=personal.settings&objAction=x">Accessibility</a></footer>\n</TD></TR></TABLE>\n</BODY>\n</HTML>')


RETURN_ROW = ('<TR>\n<TD STYLE="height: 20px;" CLASS="tabForeground" COLSPAN="100">\n<INPUT CLASS="saveButton" TYPE="BUTTON" ONCLICK="goReturn();" VALUE="Return">\n\n</TD>\n</TR>\n'
              '<TR CLASS="horizontalCellDivider">\n<TD CLASS="featuredItemBG" COLSPAN="100"><IMG HEIGHT="1" alt="" SRC="/img/spacer.gif" WIDTH="2" border="0"></TD>\n</TR>\n')

# 26.2 and later: the header cells are <TH>
LR_RESULT = lr_page('My LiveReport', '<TABLE style="border:0;border-collapse:separate;border-spacing:1px;">\n' + RETURN_ROW +
    '<TR CLASS="reportColumnHeader">\n'
    '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="RIGHT">&nbsp;dataid&nbsp;</TH>\n'
    '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="LEFT">&nbsp;name&nbsp;</TH>\n'
    '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="CENTER">&nbsp;modified&nbsp;</TH>\n'
    '<TH CLASS="cs-valign-bottom" tabindex="0" ALIGN="LEFT">&nbsp;name&nbsp;</TH>\n'
    '</TR>\n'
    '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP tabindex="0">&nbsp;2000&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;M&uuml;ller &amp; Söhne &lt;b&gt;x&lt;/b&gt;&nbsp;</TD>\n'
    '<TD ALIGN="CENTER" NOWRAP tabindex="0">&nbsp;12/04/2026&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;?&nbsp;</TD>\n</TR>\n'
    '<TR BGCOLOR="#EEEEEE">\n<TD ALIGN="RIGHT" NOWRAP tabindex="0">&nbsp;-17&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp; two  spaces &nbsp;</TD>\n'
    '<TD ALIGN="CENTER" NOWRAP tabindex="0">&nbsp;?&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP tabindex="0">&nbsp;&nbsp;</TD>\n</TR>\n'
    '</TABLE>')

# up to 25.4: the header cells are <TD> - here with the notice of the record limit
LR_RESULT_OLD = lr_page('Old LiveReport', '<TABLE  style="border:0;border-collapse:separate;border-spacing:1px;">\n'
    '<TR>\n<TD STYLE="height: 20px;" CLASS="tabForeground">\n<INPUT CLASS="saveButton" TYPE="BUTTON" ONCLICK="goReturn();" VALUE="Return">\n</TD>\n'
    '<TD STYLE="height: 20px;" CLASS="tabForeground" COLSPAN="100">\n&nbsp;Record limit of 2 was reached: results truncated.\n</TD>\n</TR>\n'
    '<TR CLASS="horizontalCellDivider">\n<TD CLASS="featuredItemBG" COLSPAN="100"><IMG HEIGHT="1" alt="" SRC="/img/spacer.gif" WIDTH="2" border="0"></TD>\n</TR>\n'
    '<TR CLASS="reportColumnHeader">\n<TD CLASS="cs-valign-bottom" ALIGN="RIGHT">&nbsp;ID&nbsp;</TD>\n<TD CLASS="cs-valign-bottom" ALIGN="LEFT">&nbsp;Name&nbsp;</TD>\n</TR>\n'
    '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP>&nbsp;1&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP>&nbsp;one&nbsp;</TD>\n</TR>\n'
    '<TR BGCOLOR="#FFFFFF">\n<TD ALIGN="RIGHT" NOWRAP>&nbsp;2&nbsp;</TD>\n<TD ALIGN="LEFT" NOWRAP>&nbsp;two&nbsp;</TD>\n</TR>\n'
    '</TABLE>')

LR_NO_ROWS = lr_page('Empty LiveReport', '<TR>\n<TD STYLE="height: 20px;" CLASS="tabForeground" COLSPAN="100">\n'
    '<INPUT CLASS="saveButton" TYPE="BUTTON" ONCLICK="goReturn();" VALUE="Return">\n&nbsp;No results found\n</TD>\n</TR>')

LR_PROMPTS = lr_page('LiveReport with inputs', '<FORM NAME="ReportPrompts" ACTION="/otcs/cs.exe">\n<INPUT TYPE="hidden" NAME="func" VALUE="ll">\n'
    '<INPUT TYPE="hidden" NAME="objId" VALUE="5003">\n<INPUT TYPE="hidden" NAME="objAction" VALUE="runReport">\n<INPUT TYPE="hidden" NAME="nextURL" VALUE="">\n<TABLE>\n'
    '<TR>\n<TD CLASS="label nowrap">&nbsp;Subtype</TD>\n<TD COLSPAN="5"><INPUT CLASS="valueEditable" TYPE="text" SIZE="40" NAME="inputLabel1" VALUE="" MAXLENGTH="255"></TD>\n</TR>\n'
    '<TR>\n<TD CLASS="label nowrap">&nbsp;Max ID</TD>\n<TD COLSPAN="5"><INPUT CLASS="valueEditable" TYPE="text" SIZE="40" NAME="maxid" VALUE="" MAXLENGTH="255"></TD>\n</TR>\n'
    '</TABLE>\n<INPUT CLASS="saveButton" type="submit" value="Update">\n</FORM>')

LR_ERROR = ('<!DOCTYPE html>\n<HTML>\n<HEAD><TITLE>Error</TITLE></HEAD>\n<BODY>\n<main tabindex="0">\n<div class="cs-form-container cs-form-message-container">\n<div>\n'
            '<div class="cs-form-line-text cs-form-message cs-form-message-error" title="Error" id="errMsg" >\n<p>\nError: Error processing request.\n</p>\n'
            '<p>\nError executing query. Refer to the Content Server logs for more detail.\n</p>\n<p>\nRequest ID: 6a5df131\n</p>\n</div>\n</div>\n</div>\n</MAIN>\n</BODY>\n</HTML>')

LR_OTHER_DISPLAY = lr_page('Bar chart', '<TABLE class="basicTable" WIDTH="100%" ID="report-run">\n<TR CLASS="browseListHeader"><TD>Type</TD><TD>Name</TD></TR>\n</TABLE>')


class Stub:
    """ The local server and what it has received. """

    def __init__(self):
        self.requests = []
        stub = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = 'HTTP/1.1'

            def log_message(self, *args):
                pass

            def _send(self, status, body, content_type='application/json', headers=None):
                data = body if isinstance(body, bytes) else (body.encode('utf-8') if isinstance(body, str) else json.dumps(body).encode('utf-8'))
                self.send_response(status)
                self.send_header('Content-Type', content_type)
                self.send_header('Content-Length', str(len(data)))
                for name, value in (headers or {}).items():
                    self.send_header(name, value)
                self.end_headers()
                try:
                    self.wfile.write(data)
                except OSError:
                    pass

            def _handle(self, method):
                url = urllib.parse.urlsplit(self.path)
                length = int(self.headers.get('Content-Length') or 0)
                body = self.rfile.read(length).decode('utf-8', 'replace') if length else ''
                query = urllib.parse.parse_qs(url.query)
                stub.requests.append({'method': method, 'path': url.path, 'query': query, 'headers': dict(self.headers.items()), 'body': body})
                path = url.path
                if query.get('func') == ['ll']:                                   # the classic UI: only the CGI itself answers, with the cookie LLCookie
                    if not path.endswith('/otcs/cs.exe'):
                        return self._send(404, {'statusCode': 404, 'message': 'Resource not found'})
                    if self.headers.get('Cookie') != f'LLCookie={OTCS_TICKET}':
                        return self._send(302, '<html>redirect</html>', 'text/html', {'Location': f'{stub.base}/otdsws/login?RFA=1%3Ahttp'})
                    html_type = 'text/html;charset=UTF-8'
                    node = (query.get('objId') or [''])[0]
                    if node == '5001':
                        return self._send(200, LR_RESULT, html_type)
                    if node == '5002':
                        return self._send(200, LR_RESULT_OLD, html_type)
                    if node == '5003':
                        if 'inputLabel1' in query and 'maxid' in query:
                            return self._send(200, LR_RESULT_OLD, html_type)
                        return self._send(200, LR_PROMPTS, html_type)
                    if node == '5004':
                        return self._send(200, LR_NO_ROWS, html_type)
                    if node == '5006':
                        return self._send(200, LR_OTHER_DISPLAY, html_type)
                    return self._send(200, LR_ERROR, html_type)
                if path.endswith('/api/v1/auth') and method == 'GET':            # a session of OTDS: Content Server returns its OTCSTicket in the header
                    if self.headers.get('OTDSTicket') == OTDS_TICKET or self.headers.get('Authorization') == f'Bearer {BEARER_TOKEN}':
                        return self._send(200, {'data': {'name': USER}}, headers={'OTCSTicket': OTCS_TICKET})
                    return self._send(401, {'error': 'Authentication Required.'})
                if path.endswith('/v1/auth') and method == 'POST':             # behind a gateway the path has no api/
                    form = urllib.parse.parse_qs(body)
                    if form.get('username') == [USER] and form.get('password') == [PASSWORD]:
                        return self._send(200, {'ticket': OTCS_TICKET})
                    return self._send(401, {'error': 'Invalid username/password specified.'})
                if path.endswith('/otdsws/v1/authentication/credentials'):
                    data = json.loads(body or '{}')
                    if data.get('user_name') == USER and data.get('password') == PASSWORD:
                        return self._send(200, {'token': 'unit-otds-token-112233', 'userId': USER, 'ticket': OTDS_TICKET})
                    return self._send(401, {'status': 401, 'error': 'Authentication failed'})
                if path.endswith('/otdsws/oauth2/token'):
                    form = urllib.parse.parse_qs(body)
                    basic = 'Basic ' + base64.b64encode(f'{CLIENT_ID}:{CLIENT_SECRET}'.encode()).decode()
                    if self.headers.get('Authorization') != basic:
                        return self._send(401, {'error': 'invalid_client'})
                    if form.get('scope') == ['otdsssoticket']:
                        return self._send(200, {'access_token': OTDS_CLIENT_TICKET, 'token_type': 'Bearer', 'expires_in': 3600})
                    return self._send(200, {'access_token': BEARER_TOKEN, 'token_type': 'Bearer', 'expires_in': 3600})
                if path.endswith('/gateway/token'):
                    form = urllib.parse.parse_qs(body)
                    if form.get('client_secret') == [APIM_CLIENT_SECRET]:
                        return self._send(200, {'access_token': APIM_TOKEN, 'token_type': 'Bearer'})
                    return self._send(401, {'error': 'invalid_client'})
                if path.endswith('/slow') or path.endswith('/nodes/777/content'):
                    time.sleep(1.5)
                    return self._send(200, {'slow': True})
                if path.endswith('/nodes/404'):
                    return self._send(404, {'error': 'Sorry, the item you requested could not be accessed.'})
                if path.endswith('/nodes/401') or path.endswith('/nodes/401/content'):
                    return self._send(401, {'error': 'Authentication Required.'})
                if path.endswith('/nodes/404/content'):
                    return self._send(404, {'error': 'Sorry, the item you requested could not be accessed.'})
                if path.endswith('/nodes/2000/content'):
                    return self._send(200, CONTENT, 'application/octet-stream')
                if path.endswith('/nodes/2000/nodes'):
                    limit = int((query.get('limit') or ['25'])[0])
                    page = int((query.get('page') or ['1'])[0])
                    results = [{'data': {'properties': {'id': 3000 + i, 'name': f'Item {i}', 'type': 144}}} for i in range(1, 4)]
                    return self._send(200, {'collection': {'paging': {'limit': limit, 'page': page, 'page_total': 5, 'range_max': 3, 'range_min': 1, 'total_count': 123}},
                                            'results': results})
                if path.endswith('/nodes/2001/nodes'):
                    return self._send(200, {'collection': {'paging': {'limit': 200, 'page': 1, 'page_total': 0, 'total_count': 0}}, 'results': []})
                if path.endswith('/echo'):
                    return self._send(200, {'ok': True, 'body': body})
                return self._send(200, {'ok': True})

            def do_GET(self):
                self._handle('GET')

            def do_POST(self):
                self._handle('POST')

            def do_PUT(self):
                self._handle('PUT')

            def do_DELETE(self):
                self._handle('DELETE')

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.server.daemon_threads = True
        self.base = f'http://127.0.0.1:{self.server.server_address[1]}'
        self.cs = f'{self.base}/otcs/cs.exe'
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def last(self, suffix=None):
        for request in reversed(self.requests):
            if suffix is None or request['path'].endswith(suffix):
                return request
        raise AssertionError(f'no request to {suffix}')

    def close(self):
        self.server.shutdown()
        self.server.server_close()


def closed_port() -> str:
    """ An address nobody listens on. """
    import socket
    with socket.socket() as sock:
        sock.bind(('127.0.0.1', 0))
        return f'http://127.0.0.1:{sock.getsockname()[1]}/otcs/cs.exe'


class Base(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.stub = Stub()

    @classmethod
    def tearDownClass(cls):
        cls.stub.close()

    def setUp(self):
        self.stub.requests.clear()

    def login(self, **kwargs):
        return xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, None, **kwargs)


class TestCompatibility(Base):

    def test_existing_calls_and_names_are_unchanged(self):
        api = xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, None)
        self.assertEqual(json.loads(api.call_get(f'{self.stub.cs}/api/v1/ping')), {'ok': True})
        self.assertEqual([t.name for t in xecm.LoginType][:4], ['OTCS_TICKET', 'OTDS_TICKET', 'OTDS_BEARER', 'APIM_OTCS_TICKET'])
        self.assertEqual([t.value for t in xecm.LoginType][:4], [1, 2, 3, 4])
        self.assertTrue(issubclass(xecm.LoginTimeoutException, Exception))
        self.assertIsNone(api.timeout)
        self.assertEqual(self.stub.last('/api/v1/ping')['headers']['User-Agent'], 'Chrome xECM')

    def test_all_login_types_send_their_header(self):
        cases = [(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, 'OTCSTicket', OTCS_TICKET),
                 (xecm.LoginType.OTDS_TICKET, self.stub.base, USER, PASSWORD, 'OTDSTicket', OTDS_TICKET),
                 (xecm.LoginType.OTDS_BEARER, self.stub.base, CLIENT_ID, CLIENT_SECRET, 'Authorization', f'Bearer {BEARER_TOKEN}'),
                 (xecm.LoginType.OTDS_CLIENT_TICKET, self.stub.base, CLIENT_ID, CLIENT_SECRET, 'OTDSTicket', OTDS_CLIENT_TICKET)]
        for login_type, url, user, secret, header, value in cases:
            with self.subTest(login_type=login_type):
                api = xecm.CSRestAPI(login_type, url, user, secret, True, None)
                api.call_get(f'{self.stub.cs}/api/v1/ping')
                self.assertEqual(self.stub.last('/api/v1/ping')['headers'].get(header), value)
                self.assertEqual(api.login_type, login_type)


class TestTimeout(Base):

    def test_timeout_is_passed_to_every_call(self):
        api = self.login(timeout=0.3)
        self.assertEqual(api.timeout, 0.3)
        started = time.time()
        for call in (lambda: api.call_get(f'{self.stub.cs}/slow'),
                     lambda: api.call_post_form_url_encoded(f'{self.stub.cs}/slow', {'a': 1}),
                     lambda: api.call_post_form_data(f'{self.stub.cs}/slow', {'a': 1}, {}),
                     lambda: api.call_put(f'{self.stub.cs}/slow', {'a': 1}),
                     lambda: api.call_delete(f'{self.stub.cs}/slow')):
            with self.assertRaises(requests.exceptions.Timeout):
                call()
        self.assertLess(time.time() - started, 5)

    def test_timeout_can_be_changed_and_none_means_no_limit(self):
        api = self.login()
        self.assertIsNone(api.timeout)
        self.assertEqual(json.loads(api.call_get(f'{self.stub.cs}/slow')), {'slow': True})      # 1.5 seconds, no timeout
        api.timeout = (0.3, 0.3)
        self.assertEqual(api.timeout, (0.3, 0.3))
        with self.assertRaises(requests.exceptions.Timeout):
            api.call_get(f'{self.stub.cs}/slow')

    def test_timeout_in_a_download_is_a_csrestapiexception_without_status(self):
        api = self.login(timeout=0.3)
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            api.node_download_bytes(self.stub.cs, 777, '')
        self.assertIsNone(raised.exception.status_code)
        self.assertIsInstance(raised.exception.__cause__, requests.exceptions.Timeout)


class TestTicket(Base):

    def test_ticket_and_login_type_can_be_read(self):
        api = self.login()
        self.assertEqual(api.ticket, OTCS_TICKET)
        self.assertEqual(api.login_type, xecm.LoginType.OTCS_TICKET)

    def test_given_ticket_means_no_login(self):
        for login_type, header, value in ((xecm.LoginType.OTCS_TICKET, 'OTCSTicket', 'given-ticket-1'),
                                          (xecm.LoginType.OTDS_TICKET, 'OTDSTicket', 'given-ticket-2'),
                                          (xecm.LoginType.OTDS_CLIENT_TICKET, 'OTDSTicket', 'given-ticket-3'),
                                          (xecm.LoginType.OTDS_BEARER, 'Authorization', 'given-token-4')):
            with self.subTest(login_type=login_type):
                self.stub.requests.clear()
                api = xecm.CSRestAPI(login_type, self.stub.cs, '', '', True, None, ticket=value)
                self.assertEqual(self.stub.requests, [])                    # nothing was sent: no login
                self.assertEqual(api.ticket, value)
                api.call_get(f'{self.stub.cs}/api/v1/ping')
                sent = self.stub.last('/api/v1/ping')['headers'].get(header)
                self.assertEqual(sent, f'Bearer {value}' if header == 'Authorization' else value)

    def test_ticket_can_be_replaced(self):
        api = self.login()
        api.ticket = 'replaced-ticket'
        self.assertEqual(api.ticket, 'replaced-ticket')
        api.call_get(f'{self.stub.cs}/api/v1/ping')
        self.assertEqual(self.stub.last('/api/v1/ping')['headers'].get('OTCSTicket'), 'replaced-ticket')

    def test_given_ticket_behind_a_gateway_still_fetches_the_gateway_token(self):
        api = xecm.CSRestAPI(xecm.LoginType.APIM_OTCS_TICKET, self.stub.cs, '', '', True, None, f'{self.stub.base}/gateway/token',
                             'client_credentials', APIM_CLIENT_ID, APIM_CLIENT_SECRET, 'api://unit/.default', ticket='given-ticket-5')
        self.assertEqual([r['path'] for r in self.stub.requests], ['/gateway/token'])
        api.call_get(f'{self.stub.cs}/v1/ping')
        headers = self.stub.last('/v1/ping')['headers']
        self.assertEqual((headers.get('OTCSTicket'), headers.get('Authorization')), ('given-ticket-5', f'Bearer {APIM_TOKEN}'))


class TestOtdsClientTicket(Base):

    def test_login_asks_for_the_scope_otdsssoticket(self):
        api = xecm.CSRestAPI(xecm.LoginType.OTDS_CLIENT_TICKET, self.stub.base, CLIENT_ID, CLIENT_SECRET, True, None)
        request = self.stub.last('/otdsws/oauth2/token')
        form = urllib.parse.parse_qs(request['body'])
        self.assertEqual(form.get('grant_type'), ['client_credentials'])
        self.assertEqual(form.get('scope'), ['otdsssoticket'])
        self.assertTrue(request['headers'].get('Authorization', '').startswith('Basic '))
        self.assertEqual(api.ticket, OTDS_CLIENT_TICKET)
        api.call_get(f'{self.stub.cs}/api/v1/ping')
        headers = self.stub.last('/api/v1/ping')['headers']
        self.assertEqual(headers.get('OTDSTicket'), OTDS_CLIENT_TICKET)
        self.assertNotIn('Authorization', headers)

    def test_bearer_login_sends_no_scope(self):
        xecm.CSRestAPI(xecm.LoginType.OTDS_BEARER, self.stub.base, CLIENT_ID, CLIENT_SECRET, True, None)
        self.assertNotIn('scope', urllib.parse.parse_qs(self.stub.last('/otdsws/oauth2/token')['body']))

    def test_wrong_client_secret_is_rejected_with_the_status(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            xecm.CSRestAPI(xecm.LoginType.OTDS_CLIENT_TICKET, self.stub.base, CLIENT_ID, 'wrong-secret', True, None)
        self.assertEqual(raised.exception.status_code, 401)
        self.assertEqual(len(self.stub.requests), 1)                        # one attempt, no retry


class TestExceptions(Base):

    def test_rejected_call_carries_status_text_and_url(self):
        api = self.login()
        url = f'{self.stub.cs}/api/v2/nodes/404'
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            api.call_get(url)
        error = raised.exception
        self.assertEqual((error.status_code, error.url), (404, url))
        self.assertIn('could not be accessed', error.response_text)
        self.assertEqual(str(error), f'Error in call_get() -> {url}: 404 {error.response_text}')      # the text as before
        self.assertNotIsInstance(error, xecm.LoginTimeoutException)
        self.assertIsInstance(error, Exception)

    def test_401_is_a_login_timeout_with_status(self):
        api = self.login()
        for call in (lambda u: api.call_get(u), lambda u: api.call_post_form_url_encoded(u, {}), lambda u: api.call_post_form_data(u, {}, {}),
                     lambda u: api.call_put(u, {}), lambda u: api.call_delete(u)):
            with self.assertRaises(xecm.LoginTimeoutException) as raised:
                call(f'{self.stub.cs}/api/v2/nodes/401')
            self.assertEqual(raised.exception.status_code, 401)
            self.assertIsInstance(raised.exception, xecm.CSRestAPIException)

    def test_functions_built_on_the_basic_calls_pass_the_exception_on(self):
        api = self.login()
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            api.node_get(self.stub.cs, 404, ['id'], False, False, False)
        self.assertEqual(raised.exception.status_code, 404)

    def test_rejected_login_carries_the_status(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, 'wrong-password', True, None)
        self.assertEqual(raised.exception.status_code, 401)
        self.assertTrue(str(raised.exception).startswith('XECMLogin Error during init: Login Error on '))
        self.assertEqual(len(self.stub.requests), 1)                        # one attempt, no retry

    def test_login_without_a_server_is_an_exception_without_status(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, closed_port(), USER, PASSWORD, True, None, timeout=2)
        self.assertIsNone(raised.exception.status_code)

    def test_exception_can_be_created_like_an_exception(self):
        self.assertEqual(str(xecm.LoginTimeoutException('text')), 'text')
        self.assertIsNone(xecm.CSRestAPIException('text').status_code)


class TestDownload(Base):

    def test_download_without_a_server_raises_a_csrestapiexception(self):
        api = self.login(timeout=2)
        base = closed_port()
        with tempfile.TemporaryDirectory() as folder:
            for call in (lambda: api.node_download_bytes(base, 2000, ''), lambda: api.node_download_file(base, 2000, '', folder, 'x.bin')):
                with self.assertRaises(xecm.CSRestAPIException) as raised:          # was an UnboundLocalError
                    call()
                self.assertIsNone(raised.exception.status_code)
                self.assertIsNone(raised.exception.response_text)
                self.assertIn('/api/v2/nodes/2000/content', raised.exception.url)
                self.assertIsInstance(raised.exception.__cause__, requests.exceptions.ConnectionError)

    def test_rejected_download_carries_the_status(self):
        api = self.login()
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            api.node_download_bytes(self.stub.cs, 404, '')
        self.assertEqual(raised.exception.status_code, 404)
        self.assertIn('could not be accessed', raised.exception.response_text)
        with self.assertRaises(xecm.LoginTimeoutException) as raised:
            api.node_download_bytes(self.stub.cs, 401, '')
        self.assertEqual(raised.exception.status_code, 401)

    def test_download_delivers_the_content(self):
        api = self.login()
        result = api.node_download_bytes(self.stub.cs, 2000, '')
        self.assertEqual((base64.b64decode(result['base64']), result['file_size']), (CONTENT, len(CONTENT)))
        with tempfile.TemporaryDirectory() as folder:
            result = api.node_download_file(self.stub.cs, 2000, '', folder, 'doc.bin')
            with open(os.path.join(folder, 'doc.bin'), 'rb') as handle:
                self.assertEqual(handle.read(), CONTENT)
            self.assertEqual(result['file_size'], len(CONTENT))


class TestLogging(Base):

    def capture(self):
        stream = io.StringIO()
        logger = logging.getLogger(f'xecm-test-{id(stream)}')
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        logger.addHandler(logging.StreamHandler(stream))
        return logger, stream

    def test_no_secret_in_the_log_on_debug(self):
        logger, stream = self.capture()
        gateway = (f'{self.stub.base}/gateway/token', 'client_credentials', APIM_CLIENT_ID, APIM_CLIENT_SECRET, 'api://unit/.default')
        apis = [xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, logger),
                xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, self.stub.base, USER, PASSWORD, True, logger),
                xecm.CSRestAPI(xecm.LoginType.OTDS_BEARER, self.stub.base, CLIENT_ID, CLIENT_SECRET, True, logger),
                xecm.CSRestAPI(xecm.LoginType.OTDS_CLIENT_TICKET, self.stub.base, CLIENT_ID, CLIENT_SECRET, True, logger),
                xecm.CSRestAPI(xecm.LoginType.APIM_OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, logger, *gateway),
                xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, '', '', True, logger, ticket='given+ticket/AbCdEf0123==')]
        for api in apis:
            api.call_get(f'{self.stub.cs}/api/v1/ping', {'a': 1}, {'Cookie': 'LLCookie=cookie-S3cret-value'})
            api.call_post_form_url_encoded(f'{self.stub.cs}/echo', {'password': PASSWORD, 'name': 'visible-value'})
            api.call_put(f'{self.stub.cs}/echo', {'body': json.dumps({'client_secret': CLIENT_SECRET})})
            api.call_delete(f'{self.stub.cs}/echo')
            api.node_download_bytes(self.stub.cs, 2000, '')
            api.subnodes_get(self.stub.cs, 2000, ['id', 'name'], False, False, False, 1)
            with self.assertRaises(xecm.CSRestAPIException):
                api.call_get(f'{self.stub.cs}/api/v2/nodes/404')
        with self.assertRaises(xecm.CSRestAPIException):
            xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, 'wrong-Passw0rd', True, logger)
        text = stream.getvalue()
        self.assertGreater(len(text), 5000)
        self.assertIn('XECMLogin successful', text)
        self.assertIn('-----------REQUEST-----------', text)
        self.assertIn('visible-value', text)                                # ordinary values stay readable
        self.assertIn('***', text)
        for secret in SECRETS + ['given+ticket/AbCdEf0123==', 'cookie-S3cret-value', 'wrong-Passw0rd', 'unit-otds-token-112233']:
            self.assertNotIn(secret, text, f'secret in the log: {secret[:6]}...')

    def test_log_level_of_the_logger_is_respected(self):
        logger, stream = self.capture()
        logger.setLevel(logging.ERROR)
        api = xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, logger)
        api.call_get(f'{self.stub.cs}/api/v1/ping')
        self.assertEqual(stream.getvalue(), '')
        with self.assertRaises(xecm.CSRestAPIException):
            api.call_get(f'{self.stub.cs}/api/v2/nodes/404')
        self.assertIn('Error in call_get()', stream.getvalue())

    def test_log_record_names_the_calling_function(self):
        stream = io.StringIO()
        logger = logging.getLogger('xecm-test-funcname')
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        handler = logging.StreamHandler(stream)
        handler.setFormatter(logging.Formatter('%(funcName)s|%(message)s'))
        logger.addHandler(handler)
        api = xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, logger)
        api.server_info(self.stub.cs)
        self.assertIn('server_info|server_info() start', stream.getvalue())
        self.assertNotIn('__write|', stream.getvalue())

    def test_a_simple_object_with_the_log_methods_works_as_logger(self):
        lines = []

        class Mini:
            def debug(self, msg): lines.append(msg)
            def info(self, msg): lines.append(msg)
            def warning(self, msg): lines.append(msg)
            def error(self, msg): lines.append(msg)

        xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, USER, PASSWORD, True, Mini())
        text = '\n'.join(lines)
        self.assertIn('XECMLogin successful', text)
        self.assertNotIn(OTCS_TICKET, text)
        self.assertNotIn(PASSWORD, text)


class TestSubnodes(Base):

    def test_new_parameters_are_sent(self):
        api = self.login()
        result = api.subnodes_get(self.stub.cs, 2000, ['id', 'name'], False, False, False, 2, limit=50, sort='desc_modify_date',
                                  where_name='Contract', where_type=[0, 144])
        query = self.stub.last('/nodes/2000/nodes')['query']
        self.assertEqual((query['limit'], query['page'], query['sort'], query['where_name'], query['where_type']),
                         (['50'], ['2'], ['desc_modify_date'], ['Contract'], ['0', '144']))
        self.assertEqual((result['total_count'], result['page'], result['limit'], result['page_total']), (123, 2, 50, 5))
        self.assertEqual([line['properties']['id'] for line in result['results']], [3001, 3002, 3003])
        api.subnodes_get(self.stub.cs, 2000, ['id'], False, False, False, 1, where_type=144)
        self.assertEqual(self.stub.last('/nodes/2000/nodes')['query']['where_type'], ['144'])

    def test_without_the_new_parameters_the_call_is_as_before(self):
        api = self.login()
        for flags, limit in (((False, False, False), '200'), ((True, False, False), '20'), ((False, True, False), '20')):
            result = api.subnodes_get(self.stub.cs, 2000, ['id', 'name'], *flags, 1)
            query = self.stub.last('/nodes/2000/nodes')['query']
            self.assertEqual(query['limit'], [limit])
            for name in ('sort', 'where_name', 'where_type'):
                self.assertNotIn(name, query)
            self.assertEqual((result['page_total'], len(result['results'])), (5, 3))
            self.assertEqual(result['limit'], int(limit))

    def test_empty_folder(self):
        api = self.login()
        result = api.subnodes_get(self.stub.cs, 2001, ['id'], False, False, False, 1)
        self.assertEqual(result, {'results': [], 'page_total': 0, 'total_count': 0, 'page': 1, 'limit': 200})


class TestLiveReport(Base):

    def test_result_is_returned_like_an_endpoint(self):
        result = self.login().livereport_run(self.stub.cs, 5001)
        self.assertEqual(result['node_id'], 5001)
        self.assertEqual(result['title'], 'My LiveReport')
        self.assertEqual(result['columns'], ['dataid', 'name', 'modified', 'name_2'])
        self.assertEqual(result['data'], [
            {'dataid': 2000, 'name': 'Müller & Söhne <b>x</b>', 'modified': '12/04/2026', 'name_2': '?'},
            {'dataid': -17, 'name': ' two  spaces ', 'modified': None, 'name_2': ''}])
        self.assertEqual((result['count'], result['truncated'], result['message']), (2, False, ''))
        json.dumps(result)

    def test_call_uses_the_classic_url_with_the_cookie_and_without_nexturl(self):
        self.login().livereport_run(self.stub.cs + '/', 5001)
        request = self.stub.last('/otcs/cs.exe')
        self.assertEqual(request['path'], '/otcs/cs.exe')
        self.assertEqual(request['query'], {'func': ['ll'], 'objId': ['5001'], 'objAction': ['RunReport']})
        self.assertEqual(request['headers'].get('Cookie'), f'LLCookie={OTCS_TICKET}')
        self.assertNotIn('nexturl', [name.lower() for name in request['query']])

    def test_page_of_older_versions_and_the_record_limit(self):
        result = self.login().livereport_run(self.stub.cs, 5002)
        self.assertEqual(result['columns'], ['ID', 'Name'])
        self.assertEqual(result['data'], [{'ID': 1, 'Name': 'one'}, {'ID': 2, 'Name': 'two'}])
        self.assertTrue(result['truncated'])
        self.assertEqual(result['message'], 'Record limit of 2 was reached: results truncated.')

    def test_inputs_by_name_and_by_position(self):
        api = self.login()
        api.livereport_run(self.stub.cs, 5003, {'inputLabel1': 144, 'maxid': 'a b&c'})
        self.assertEqual(self.stub.last('/otcs/cs.exe')['query'], {'func': ['ll'], 'objId': ['5003'], 'objAction': ['RunReport'], 'inputLabel1': ['144'], 'maxid': ['a b&c']})
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            api.livereport_run(self.stub.cs, 5003, [144, 3000])                     # the second input has its own name in this LiveReport
        self.assertEqual(self.stub.last('/otcs/cs.exe')['query']['inputLabel2'], ['3000'])
        self.assertIn('inputLabel1 (Subtype), maxid (Max ID)', str(raised.exception))

    def test_missing_inputs_are_named(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            self.login().livereport_run(self.stub.cs, 5003)
        self.assertIn('needs input values - inputLabel1 (Subtype), maxid (Max ID)', str(raised.exception))
        self.assertNotIsInstance(raised.exception, xecm.LoginTimeoutException)
        self.assertEqual(raised.exception.status_code, 200)

    def test_no_rows(self):
        result = self.login().livereport_run(self.stub.cs, 5004)
        self.assertEqual((result['columns'], result['data'], result['count'], result['truncated']), ([], [], 0, False))
        self.assertEqual(result['message'], 'No results found')

    def test_error_page_of_content_server_is_an_exception_with_its_message(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            self.login().livereport_run(self.stub.cs, 5005)
        self.assertIn('Error executing query. Refer to the Content Server logs for more detail.', str(raised.exception))
        self.assertEqual(raised.exception.status_code, 200)
        self.assertTrue(raised.exception.url.endswith('/otcs/cs.exe'))

    def test_other_display_type_is_named(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            self.login().livereport_run(self.stub.cs, 5006)
        self.assertIn('Auto LiveReport', str(raised.exception))

    def test_ticket_which_is_not_accepted_is_a_login_timeout(self):
        api = xecm.CSRestAPI(xecm.LoginType.OTCS_TICKET, self.stub.cs, '', '', True, None, ticket='expired-ticket')
        with self.assertRaises(xecm.LoginTimeoutException) as raised:
            api.livereport_run(self.stub.cs, 5001)
        self.assertEqual(raised.exception.status_code, 302)

    def test_login_with_otds_ticket_fetches_the_otcs_ticket_first(self):
        api = xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, self.stub.base, USER, PASSWORD, True, None)
        result = api.livereport_run(self.stub.cs, 5001)
        self.assertEqual(result['count'], 2)
        self.assertEqual(self.stub.last('/api/v1/auth')['headers'].get('OTDSTicket'), OTDS_TICKET)
        self.assertEqual(self.stub.last('/otcs/cs.exe')['headers'].get('Cookie'), f'LLCookie={OTCS_TICKET}')

    def test_behind_a_gateway_the_error_explains_the_classic_url(self):
        api = xecm.CSRestAPI(xecm.LoginType.APIM_OTCS_TICKET, self.stub.cs, '', '', True, None, f'{self.stub.base}/gateway/token',
                             'client_credentials', APIM_CLIENT_ID, APIM_CLIENT_SECRET, 'api://unit/.default', ticket=OTCS_TICKET)
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            api.livereport_run(f'{self.stub.base}/gateway/cs', 5001)
        message = str(raised.exception)
        self.assertEqual(raised.exception.status_code, 404)
        self.assertIn('classic URL', message)
        self.assertIn('API gateway', message)
        self.assertIn('not with the REST API path', message)
        self.assertEqual(self.stub.last('/gateway/cs')['headers'].get('Authorization'), f'Bearer {APIM_TOKEN}')

    def test_wrong_base_url_explains_the_classic_url(self):
        with self.assertRaises(xecm.CSRestAPIException) as raised:
            self.login().livereport_run(f'{self.stub.base}/somewhere', 5001)
        self.assertIn('classic URL', str(raised.exception))
        self.assertNotIn('API gateway', str(raised.exception))

    def test_inputs_must_be_a_dict_or_a_list(self):
        with self.assertRaises(xecm.CSRestAPIException):
            self.login().livereport_run(self.stub.cs, 5001, 'inputLabel1=1')

    def test_no_secret_in_the_log(self):
        stream = io.StringIO()
        logger = logging.getLogger('xecm-unit-livereport')
        logger.handlers = [logging.StreamHandler(stream)]
        logger.setLevel(logging.DEBUG)
        logger.propagate = False
        api = xecm.CSRestAPI(xecm.LoginType.OTDS_TICKET, self.stub.base, USER, PASSWORD, True, logger)
        api.livereport_run(self.stub.cs, 5001)
        text = stream.getvalue()
        self.assertIn('livereport_run() finished', text)
        for secret in (OTCS_TICKET, OTDS_TICKET, PASSWORD):
            self.assertNotIn(secret, text)


class TestUserAgent(Base):

    def test_user_agent_can_be_set(self):
        api = self.login(user_agent='my-script/1.0')
        self.assertEqual(self.stub.last('/api/v1/auth')['headers']['User-Agent'], 'my-script/1.0')     # also during the login
        self.assertEqual(api.user_agent, 'my-script/1.0')
        api.user_agent = 'my-script/1.1'
        api.call_get(f'{self.stub.cs}/api/v1/ping')
        self.assertEqual(self.stub.last('/api/v1/ping')['headers']['User-Agent'], 'my-script/1.1')
        api.node_download_bytes(self.stub.cs, 2000, '')
        self.assertEqual(self.stub.last('/nodes/2000/content')['headers']['User-Agent'], 'my-script/1.1')

    def test_default_user_agent(self):
        api = self.login()
        self.assertEqual(api.user_agent, 'Chrome xECM')
        self.assertEqual(self.stub.last('/api/v1/auth')['headers']['User-Agent'], 'Chrome xECM')
        other = self.login(user_agent='other/2')
        self.assertEqual((api.user_agent, other.user_agent), ('Chrome xECM', 'other/2'))            # per instance


if __name__ == '__main__':
    unittest.main()
