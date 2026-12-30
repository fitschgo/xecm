# Copyright (c) 2025-2026 Philipp Egger. All rights reserved.
# xECM Human-Use License 1.0 - see the file LICENSE or https://www.xecm-successfactors.com/xecm-license.html
# Free of charge for natural persons. No AI training and no use by AI systems. Violations will be prosecuted.

__author__ = "Philipp Egger"
__copyright__ = "Copyright (C) 2025-2026, Philipp Egger"
__license__ = "xECM Human-Use License 1.0 (LicenseRef-xECM-Human-Use-1.0)"
__credits__ = ["Philipp Egger"]
__maintainer__ = "Philipp Egger"
__email__ = "philipp.egger@handel-it.com"

import base64
import html
import logging
import requests
import enum
import urllib.parse
import json
import os
import re
import warnings
from datetime import datetime

class CSRestAPIException(Exception):
    """ Raised when a call of the REST API failed.

    Attributes:
        status_code (int):
            The HTTP status code of the response - None if there was no response (i.e. the connection failed).
        response_text (str):
            The body of the response - None if there was no response.
        url (str):
            The called URL.

    """
    def __init__(self, message: str = '', status_code: int = None, response_text: str = None, url: str = None) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.response_text = response_text
        self.url = url

class LoginTimeoutException(CSRestAPIException):
    """ Raised when the ticket is not valid anymore (HTTP status code 401) - do a re-login. """
    pass

class LoginType(enum.Enum):
    OTCS_TICKET = enum.auto()
    OTDS_TICKET = enum.auto()
    OTDS_BEARER = enum.auto()
    APIM_OTCS_TICKET = enum.auto()
    OTDS_CLIENT_TICKET = enum.auto()

# What must never be written to a log: HTTP headers and fields carrying a ticket, a token, a password or a client secret.
_SECRET_HEADERS = ('OTCSTicket', 'OTDSTicket', 'Authorization', 'Proxy-Authorization', 'Cookie', 'Set-Cookie')
_SECRET_FIELDS = ('password', 'pwd', 'pw_or_client_secret', 'client_secret', 'apim_client_secret', 'ticket', 'otcsticket', 'otdsticket',
                  'token', 'access_token', 'refresh_token', 'id_token', 'authorization', 'proxy-authorization', 'cookie', 'set-cookie')
_SECRET_MASK = '***'
_RE_SECRET_HEADER = re.compile(r'(?im)^([ \t]*(?:' + '|'.join(re.escape(h) for h in _SECRET_HEADERS) + r')[ \t]*:[ \t]*)[^\r\n]*')
_RE_SECRET_FIELD = re.compile(r'(?i)(?P<key>(?P<q>[\'"])(?:' + '|'.join(re.escape(f) for f in _SECRET_FIELDS) + r')(?P=q)\s*:\s*)b?(?P<v>[\'"])(?:\\.|(?!(?P=v)).)*(?P=v)', re.S)
_RE_SECRET_FORM = re.compile(r'(?i)(?<![A-Za-z0-9_])((?:' + '|'.join(re.escape(f) for f in _SECRET_FIELDS if '-' not in f) + r')=)[^&\s\'"]*')
_RE_SECRET_ENCODED = re.compile(r'(?i)(%22(?:' + '|'.join(re.escape(f) for f in _SECRET_FIELDS) + r')%22(?:\+|%20)*%3A(?:\+|%20)*%22)(?:%5C%22|(?!%22).)*(%22)')

def _mask_secrets(text, secrets = None) -> str:
    """ Mask tickets, tokens, passwords and client secrets in a text which is written to a log.

    Args:
        text (str):
            The text to be logged.
        secrets (iterable, optional):
            Known secret values (i.e. the ticket of the current login) which are masked wherever they appear.

    Returns:
        str: the text without secrets

    """
    retval = text if isinstance(text, str) else str(text)
    # known values first: they can appear anywhere (i.e. in a response or in an error message)
    if secrets:
        for secret in sorted((x for x in secrets if x), key=len, reverse=True):
            retval = retval.replace(secret, _SECRET_MASK)
    # HTTP headers of a printed request: OTCSTicket: xyz -> OTCSTicket: ***
    retval = _RE_SECRET_HEADER.sub(lambda m: m.group(1) + _SECRET_MASK, retval)
    # fields of a dict or of a JSON document: 'password': 'xyz' -> 'password': '***'
    retval = _RE_SECRET_FIELD.sub(lambda m: m.group('key') + m.group('v') + _SECRET_MASK + m.group('v'), retval)
    # fields of a form or of a query string: password=xyz -> password=***
    retval = _RE_SECRET_FORM.sub(lambda m: m.group(1) + _SECRET_MASK, retval)
    # fields of a JSON document inside of a form field (i.e. body={"password":"xyz"} is sent URL encoded)
    retval = _RE_SECRET_ENCODED.sub(lambda m: m.group(1) + _SECRET_MASK + m.group(2), retval)
    return retval

class _MaskedLogger:
    """ The logger used inside of CSRestAPI: it masks the secrets of every message and passes it on to the logger of the caller. """

    def __init__(self, logger, secrets: set) -> None:
        self.__target = logger
        self.__secrets = secrets

    def __write(self, level: int, method: str, msg, args, kwargs) -> None:
        enabled = getattr(self.__target, 'isEnabledFor', None)
        if callable(enabled) and not enabled(level):
            return
        args = tuple(_mask_secrets(a, self.__secrets) if isinstance(a, (str, bytes, dict, list, tuple)) else a for a in args)
        if isinstance(self.__target, (logging.Logger, logging.LoggerAdapter)) and 'stacklevel' not in kwargs:
            # the log record names the function of CSRestAPI which wrote the message - not this class
            kwargs['stacklevel'] = 3
        getattr(self.__target, method)(_mask_secrets(msg, self.__secrets), *args, **kwargs)

    def debug(self, msg, *args, **kwargs) -> None:
        self.__write(logging.DEBUG, 'debug', msg, args, kwargs)

    def info(self, msg, *args, **kwargs) -> None:
        self.__write(logging.INFO, 'info', msg, args, kwargs)

    def warning(self, msg, *args, **kwargs) -> None:
        self.__write(logging.WARNING, 'warning', msg, args, kwargs)

    def error(self, msg, *args, **kwargs) -> None:
        self.__write(logging.ERROR, 'error', msg, args, kwargs)

    def critical(self, msg, *args, **kwargs) -> None:
        self.__write(logging.CRITICAL, 'critical', msg, args, kwargs)

    def exception(self, msg, *args, **kwargs) -> None:
        self.__write(logging.ERROR, 'exception', msg, args, kwargs)

    def __getattr__(self, name: str):
        return getattr(self.__target, name)

def _livereport_cell_text(fragment: str) -> str:
    """Get the text of a table cell of the LiveReport page: without tags, without the padding (&nbsp;) and with decoded entities.

    Args:
        fragment (str):
            The HTML between <TD ...> and </TD>.

    Returns:
        str: the text of the cell

    """
    text = re.sub(r'(?i)<br\s*/?>', '\n', fragment)
    text = re.sub(r'(?s)<[^>]+>', '', text).strip(' \t\r\n')
    # Content Server pads every value with one &nbsp; on both sides
    if text[:6].lower() == '&nbsp;':
        text = text[6:]
    if text[-6:].lower() == '&nbsp;':
        text = text[:-6]
    return html.unescape(text)

def _livereport_plain_text(fragment: str) -> str:
    """Get the readable text of an HTML fragment of the LiveReport page - on one line.

    Args:
        fragment (str):
            The HTML fragment.

    Returns:
        str: the text

    """
    text = re.sub(r'(?s)<[^>]+>', ' ', fragment)
    text = html.unescape(text).replace('\xa0', ' ')
    return re.sub(r'\s+', ' ', text).strip()

def _livereport_parse(page: str) -> dict:
    """Read the result page of a LiveReport (classic UI, display type 'Auto LiveReport').

    Args:
        page (str):
            The HTML page returned by <cs>?func=ll&objId=<id>&objAction=RunReport

    Returns:
        dict: {'kind': 'result', 'title': str, 'columns': list, 'data': list, 'count': int, 'truncated': bool, 'message': str} or
              {'kind': 'error', 'message': str} - Content Server answered with its error page or
              {'kind': 'inputs', 'inputs': [{'name': str, 'prompt': str}, ...]} - the LiveReport asks for input values or
              {'kind': 'login'} - the login page or
              {'kind': 'unknown', 'title': str} - no result table, i.e. another display type than 'Auto LiveReport'

    """
    body = re.sub(r'(?is)<(script|style)\b.*?</\1\s*>', '', page)
    m = re.search(r'(?is)<title[^>]*>(.*?)</title>', page)
    title = _livereport_plain_text(m.group(1)) if m else ''

    # error page of Content Server: HTTP 200, the message is in the element with the id errMsg
    m = re.search(r'(?is)<div[^>]*\bid="errMsg"[^>]*>(.*?)</div>', body)
    if m:
        parts = [_livereport_plain_text(x) for x in re.findall(r'(?is)<p[^>]*>(.*?)</p>', m.group(1))]
        parts = [x for x in parts if x]
        return {'kind': 'error', 'message': ' '.join(parts) if parts else _livereport_plain_text(m.group(1))}

    header = re.search(r'(?is)<tr[^>]*\bclass="reportColumnHeader"[^>]*>(.*?)</tr>', body)
    if header:
        # header cells are <TH> since 26.2 and <TD> before
        columns = [_livereport_cell_text(x) for x in re.findall(r'(?is)<t[hd]\b[^>]*>(.*?)</t[hd]\s*>', header.group(1))]

        # unique keys for the rows: a second column with the same name gets the suffix _2
        keys = []
        for column in columns:
            key = column
            n = 1
            while key in keys:
                n += 1
                key = f'{column}_{n}'
            keys.append(key)

        end = re.search(r'(?i)</table\s*>', body[header.end():])
        rows_html = body[header.end(): header.end() + end.start()] if end else body[header.end():]

        data = []
        for row in re.findall(r'(?is)<tr\b[^>]*\bbgcolor=[^>]*>(.*?)</tr\s*>', rows_html):
            values = []
            for attributes, cell in re.findall(r'(?is)<td\b([^>]*)>(.*?)</td\s*>', row):
                value = _livereport_cell_text(cell)
                align = re.search(r'(?i)\balign="?([a-z]+)', attributes)
                align = align.group(1).upper() if align else ''
                if align == 'RIGHT' and re.fullmatch(r'-?\d+', value):
                    # Content Server aligns integer values to the right
                    value = int(value)
                elif align == 'CENTER' and value == '?':
                    # a value which is not defined (NULL) is shown as ? and centered - a string is aligned to the left
                    value = None
                values.append(value)
            record = {}
            for i, key in enumerate(keys):
                record[key] = values[i] if i < len(values) else None
            data.append(record)

        # the notice in front of the header - i.e. 'Record limit of 100 was reached: results truncated.'
        message = ''
        table_start = max(body.lower().rfind('<table', 0, header.start()), 0)
        for cell in re.findall(r'(?is)<td\b[^>]*\bclass="tabForeground"[^>]*>(.*?)</td\s*>', body[table_start:header.start()]):
            text = _livereport_plain_text(cell)
            if text:
                message = text
        return {'kind': 'result', 'title': title, 'columns': keys, 'data': data, 'count': len(data), 'truncated': message != '', 'message': message}

    # the LiveReport asks for its input values
    m = re.search(r'(?is)<form[^>]*\bname="ReportPrompts"[^>]*>(.*?)</form\s*>', body)
    if m:
        inputs = []
        for row in re.findall(r'(?is)<tr\b[^>]*>(.*?)</tr\s*>', m.group(1)):
            name = re.search(r'(?is)<(?:input|select|textarea)\b[^>]*\bname="([^"]+)"', row)
            if not name:
                continue
            prompt = re.search(r'(?is)<td[^>]*\bclass="label[^"]*"[^>]*>(.*?)</td\s*>', row)
            inputs.append({'name': name.group(1), 'prompt': _livereport_plain_text(prompt.group(1)) if prompt else ''})
        if not inputs:
            for name in re.findall(r'(?is)<input\b(?![^>]*\btype="hidden")[^>]*\bname="([^"]+)"', m.group(1)):
                inputs.append({'name': name, 'prompt': ''})
        return {'kind': 'inputs', 'inputs': inputs}

    # no rows: the button 'Return' followed by the notice - i.e. 'No results found'
    for cell in re.findall(r'(?is)<td\b[^>]*\bclass="tabForeground"[^>]*>(.*?)</td\s*>', body):
        if 'goreturn' in cell.lower():
            return {'kind': 'result', 'title': title, 'columns': [], 'data': [], 'count': 0, 'truncated': False, 'message': _livereport_plain_text(cell)}

    if re.search(r'(?i)name="?LoginForm|otdsws/login|func=ll\.login|name="?otds_username', body):
        return {'kind': 'login'}

    return {'kind': 'unknown', 'title': title}

class CSRestAPI:
    """ Do Login and get OTCSTicket, OTDSTicket or Bearer Token """
    __logger: logging.Logger
    __useragent = 'Chrome xECM'
    __base_url = ''
    __ticket = ''
    __usr = ''
    __pwd = ''
    __apim_enabled = False
    __apim_login_url = ''
    __apim_grant_type = ''
    __apim_client_id = ''
    __apim_client_secret = ''
    __apim_scope = ''
    __apim_bearer_token = ''
    __verify_ssl = True
    __timeout = None
    __login_type: LoginType
    __volumes_hash = {}
    __category_hash = {}

    def __init__(
        self,
        login_type: LoginType,
        login_url: str,
        user_or_client_id: str,
        pw_or_client_secret: str,
        verify_ssl: bool,
        logger: logging.Logger,
        apim_login_url='',
        apim_grant_type='',
        apim_client_id='',
        apim_client_secret='',
        apim_scope='',
        timeout=None,
        ticket='',
        user_agent='Chrome xECM'
    ) -> None:
        """Initialize the XECMLogin class.

        Args:
            login_type (LoginType):
                The type of login OTCSTicket, OTDSTicket, OTDSBearerToken or OTDSTicket of an oAuth2 client (OTDS_CLIENT_TICKET)
            login_url (str):
                The base URL of the OTCS or OTDS Server.
            user_or_client_id (str):
                The username of the user or client ID of the oAuth2 client (depending on the login_type).
            pw_or_client_secret (str):
                The password of the user or client secret of the oAuth2 client (depending on the login_type).
            verify_ssl (bool):
                Should the SSL Certificate be verified
            logger (logging.Logger, optional - set to None if not needed):
                The logging object to use for all log messages. Tickets, tokens, passwords and client secrets are masked in all log messages.
            apim_login_url (str):
                The Azure Login URL i.e. https://login.microsoftonline.com/<uid>/v2.0/token
            apim_grant_type (str):
                The grant_type used - i.e. client_credentials.
            apim_client_id (str):
                The client_id - corresponds to a uid
            apim_client_secret (str):
                The client_secret
            apim_scope (str):
                The scope - i.e. api://<uid>/.default
            timeout (float or tuple, optional):
                The timeout in seconds for every call - a number or a tuple (connect timeout, read timeout). None (default) means no timeout.
            ticket (str, optional):
                An existing OTCSTicket, OTDSTicket or Bearer Token (depending on the login_type). If set, no login is done - username and password can be left empty.
            user_agent (str, optional):
                The User-Agent header sent with every call. Default is 'Chrome xECM'.

        """
        # the secrets of this instance - they are masked in every log message
        self.__secrets = set()
        try:
            # check logger
            if logger:
                self.__logger = _MaskedLogger(logger, self.__secrets)
            else:
                self.__logger = None

            self.__verify_ssl = verify_ssl
            self.__timeout = timeout
            if user_agent:
                self.__useragent = user_agent

            self.__login_type = login_type

            # url check if last char is / and add it if missing
            self.__base_url = self.__check_url(login_url)
            self.__usr = user_or_client_id
            self.__pwd = pw_or_client_secret
            self.__remember_secret(self.__pwd)
            if self.__usr and self.__pwd:
                # the client id and the client secret are sent as basic authentication
                self.__remember_secret(base64.b64encode(f'{self.__usr}:{self.__pwd}'.encode('utf-8')).decode())

            if self.__login_type == LoginType.APIM_OTCS_TICKET:
                # check additional parameters
                if apim_login_url and apim_grant_type and apim_client_id and apim_client_secret and apim_scope:
                    self.__apim_enabled = True
                    self.__apim_login_url = apim_login_url
                    self.__apim_grant_type = apim_grant_type
                    self.__apim_client_id = apim_client_id
                    self.__apim_client_secret = apim_client_secret
                    self.__apim_scope = apim_scope
                    self.__remember_secret(self.__apim_client_secret)
                else:
                    raise Exception('Please provide all apim_* parameters')

                if self.__logger:
                    self.__logger.info(f'Create Azure APIM Token client_id and client_secret.')

                self.__apim_bearer_token = self.__apim_token(self.__apim_client_id, self.__apim_client_secret)
                self.__remember_secret(self.__apim_bearer_token)
            elif self.__login_type not in (LoginType.OTCS_TICKET, LoginType.OTDS_TICKET, LoginType.OTDS_BEARER, LoginType.OTDS_CLIENT_TICKET):
                raise Exception('LoginType not supported.')

            if ticket:
                # use the given ticket or token - no login
                if self.__logger:
                    self.__logger.info(f'Use the given ticket - no login.')
                self.ticket = ticket
            # check login_type OTCS_TICKET or OTDS_TICKET or OTDS_BEARER (default)
            elif self.__login_type == LoginType.OTCS_TICKET or self.__login_type == LoginType.APIM_OTCS_TICKET:
                if self.__logger:
                    self.__logger.info(f'Create OTCSTicket with username and password.')
                self.ticket = self.__otcs_login(self.__usr, self.__pwd)
                if self.__logger:
                    self.__logger.info(f'OTCSTicket created.')
            elif self.__login_type == LoginType.OTDS_TICKET:
                if self.__logger:
                    self.__logger.info(f'Create OTDSTicket with username and password.')
                self.ticket = self.__otds_login(self.__usr, self.__pwd)
                if self.__logger:
                    self.__logger.info(f'OTDSTicket created.')
            elif self.__login_type == LoginType.OTDS_BEARER:
                if self.__logger:
                    self.__logger.info(f'Create Bearer Token in OTDS with client_id and client_secret.')
                self.ticket = self.__otds_token(self.__usr, self.__pwd)
                if self.__logger:
                    self.__logger.info(f'Bearer Token created.')
            elif self.__login_type == LoginType.OTDS_CLIENT_TICKET:
                if self.__logger:
                    self.__logger.info(f'Create OTDSTicket in OTDS with client_id and client_secret.')
                self.ticket = self.__otds_token(self.__usr, self.__pwd, 'otdsssoticket')
                if self.__logger:
                    self.__logger.info(f'OTDSTicket created.')

        except Exception as innerErr:
            error_message = f'XECMLogin Error during init: {innerErr}.'
            if self.__logger:
                self.__logger.info(error_message)
            raise CSRestAPIException(error_message, getattr(innerErr, 'status_code', None), getattr(innerErr, 'response_text', None), getattr(innerErr, 'url', None))

        if self.__logger:
            self.__logger.info(f'XECMLogin successful.')

    @property
    def ticket(self) -> str:
        """ The OTCSTicket, OTDSTicket or Bearer Token of the current login (depending on the login_type). It can be set to use an existing or a refreshed ticket. """
        return self.__ticket

    @ticket.setter
    def ticket(self, value: str) -> None:
        self.__ticket = value if value else ''
        self.__remember_secret(self.__ticket)

    @property
    def login_type(self) -> LoginType:
        """ The type of login this instance uses. """
        return self.__login_type

    @property
    def timeout(self):
        """ The timeout in seconds for every call - a number or a tuple (connect timeout, read timeout). None means no timeout. """
        return self.__timeout

    @timeout.setter
    def timeout(self, value) -> None:
        self.__timeout = value

    @property
    def user_agent(self) -> str:
        """ The User-Agent header sent with every call. """
        return self.__useragent

    @user_agent.setter
    def user_agent(self, value: str) -> None:
        self.__useragent = value if value else 'Chrome xECM'

    def __remember_secret(self, value: str) -> None:
        """Remember a secret (ticket, token, password, client secret) to mask it in every log message.

        Args:
            value (str):
                The secret.

        Returns:
            None

        """
        if value and isinstance(value, str) and len(value) >= 4:
            self.__secrets.add(value)
            # the same value as it is written in a form or in a query string
            self.__secrets.add(urllib.parse.quote(value, safe=''))
            self.__secrets.add(urllib.parse.quote_plus(value))

    def __add_auth_headers(self, req_headers: dict) -> None:
        """Add the header(s) which authenticate a call - depending on the login_type.

        Args:
            req_headers (dict):
                The HTTP headers of the call.

        Returns:
            None

        """
        if self.__login_type == LoginType.OTCS_TICKET or self.__login_type == LoginType.APIM_OTCS_TICKET:
            if self.__apim_enabled:
                req_headers['Authorization'] = f'Bearer {self.__apim_bearer_token}'
            req_headers['OTCSTicket'] = self.__ticket
        elif self.__login_type == LoginType.OTDS_TICKET or self.__login_type == LoginType.OTDS_CLIENT_TICKET:
            if self.__apim_enabled:
                req_headers['Authorization'] = f'Bearer {self.__apim_bearer_token}'
            req_headers['OTDSTicket'] = self.__ticket
        elif self.__login_type == LoginType.OTDS_BEARER:
            req_headers['Authorization'] = f'Bearer {self.__ticket}'
        else:
            raise Exception('LoginType not supported.')

    def __otcs_login(self, username: str, password: str) -> str:
        """Do login at Content Server and return the OTCSTicket.

        Args:
            username (str):
                The username of the ContentServer user.
            password (str):
                The password of the ContentServer user.

        Returns:
            str: OTCSTicket

        """

        error_message = ''
        otcsticket = ''
        apiendpoint = 'api/v1/auth'
        if self.__apim_enabled:
            apiendpoint = 'v1/auth'
        url = urllib.parse.urljoin(self.__base_url, apiendpoint)

        params = { 'username': username, 'password': password }

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/x-www-form-urlencoded'}
        if self.__apim_enabled:
            req_headers['Authorization'] = f'Bearer {self.__apim_bearer_token}'
        r = requests.post(url=url, data=params, headers=req_headers, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            # get OTCSTicket from response
            r_text = r.text

            if self.__logger:
                self.__logger.debug(f'-----------RESPONSE-----------\r\n{r_text}')

            try:
                resObj = json.loads(r_text)
                otcsticket = resObj.get('ticket', '')
            except Exception as innerErr:
                error_message = f'Login Error OTCSTicket on {url} on Result Parse: {innerErr}. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

            if otcsticket == '':
                error_message = f'Login Error on {url}: no OTCS ticket created. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

        else:
            error_message = f'Login Error on {url}: {r.status_code} {r.text}'
            if self.__logger:
                self.__logger.error(error_message)
            raise CSRestAPIException(error_message, r.status_code, r.text, url)

        return otcsticket

    def __otds_login(self, username: str, password: str) -> str:
        """Do login at OTDS and return the OTDSTicket.

        Args:
            username (str):
                The username of the OTDS user.
            password (str):
                The password of the OTDS user.

        Returns:
            str: OTDSTicket

        """

        error_message = ''
        otdsticket = ''
        apiendpoint = 'otdsws/v1/authentication/credentials'
        if self.__apim_enabled:
            apiendpoint = 'v1/authentication/credentials'

        url = urllib.parse.urljoin(self.__base_url, apiendpoint)

        params = { 'user_name': username, 'password': password }

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json;charset=utf-8'}
        if self.__apim_enabled:
            req_headers['Authorization'] = f'Bearer {self.__apim_bearer_token}'
        r = requests.post(url=url, data=json.dumps(params), headers=req_headers, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            # get OTDSTicket from response
            r_text = r.text

            if self.__logger:
                self.__logger.debug(f'-----------RESPONSE-----------\r\n{r_text}')

            try:
                resObj = json.loads(r_text)
                otdsticket = resObj.get('ticket', '')
            except Exception as innerErr:
                error_message = f'Login Error OTDSTicket on {url} on Result Parse: {innerErr}. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

            if otdsticket == '':
                error_message = f'Login Error on {url}: no OTDS ticket created. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

        else:
            error_message = f'Login Error on {url}: {r.status_code} {r.text}'
            if self.__logger:
                self.__logger.error(error_message)
            raise CSRestAPIException(error_message, r.status_code, r.text, url)

        return otdsticket

    def __otds_token(self, client_id: str, client_secret: str, scope: str = '') -> str:
        """Do login at OTDS and return the Bearer Token - or the OTDSTicket of the oAuth2 client if the scope is 'otdsssoticket'.

        Args:
            client_id (str):
                The client id of the OTDS oAuth2 client.
            client_secret (str):
                The client secret of the OTDS oAuth2 client.
            scope (str, optional):
                The scope of the token. With 'otdsssoticket' OTDS returns an OTDSTicket instead of a Bearer Token.

        Returns:
            str: Bearer Token or OTDSTicket

        """

        error_message = ''
        bearer_token = ''
        apiendpoint = 'otdsws/oauth2/token'
        url = urllib.parse.urljoin(self.__base_url, apiendpoint)

        params = { 'grant_type': 'client_credentials', 'requested_token_type': 'urn:ietf:params:oauth:token-type:access_token' }
        token_name = 'OTDS Bearer Token'
        if scope:
            params['scope'] = scope
            if scope == 'otdsssoticket':
                token_name = 'OTDS ticket'

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/x-www-form-urlencoded'}
        r = requests.post(url=url, data=params, headers=req_headers, auth=(client_id, client_secret), verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            # get OTDSTicket from response
            r_text = r.text

            if self.__logger:
                self.__logger.debug(f'-----------RESPONSE-----------\r\n{r_text}')

            try:
                resObj = json.loads(r_text)
                bearer_token = resObj.get('access_token', '')
            except Exception as innerErr:
                error_message = f'Login Error Bearer Token on {url} on Result Parse: {innerErr}. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

            if bearer_token == '':
                error_message = f'Login Error on {url}: no {token_name} created. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

        else:
            error_message = f'Login Error on {url}: {r.status_code} {r.text}'
            if self.__logger:
                self.__logger.error(error_message)
            raise CSRestAPIException(error_message, r.status_code, r.text, url)

        return bearer_token

    def __apim_token(self, client_id: str, client_secret: str) -> str:
        """Do login at OTDS and return the Bearer Token.

        Args:
            client_id (str):
                The client id of the APIM Azure oAuth2 client.
            client_secret (str):
                The client secret of the APIM Azure oAuth2 client.

        Returns:
            str: Bearer Token

        """

        error_message = ''
        bearer_token = ''
        url = self.__apim_login_url

        params = { 'grant_type': self.__apim_grant_type, 'client_id': client_id, 'client_secret': client_secret, 'scope': self.__apim_scope }

        # do REST API call to CS
        #r = requests.post(url=url, data=params, headers={'User-Agent': self.__useragent, 'Content-Type': 'application/x-www-form-urlencoded'}, auth=(client_id, client_secret), verify=self.__verify_ssl, timeout=self.__timeout)
        r = requests.post(url=url, data=params, headers={'User-Agent': self.__useragent, 'Content-Type': 'application/x-www-form-urlencoded'}, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            # get OTDSTicket from response
            r_text = r.text

            if self.__logger:
                self.__logger.debug(f'-----------RESPONSE-----------\r\n{r_text}')

            try:
                resObj = json.loads(r_text)
                bearer_token = resObj.get('access_token', '')
            except Exception as innerErr:
                error_message = f'Login Error Bearer Token on {url} on Result Parse: {innerErr}. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

            if bearer_token == '':
                error_message = f'Login Error on {url}: no APIM Bearer Token created. Response was {r_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)

        else:
            error_message = f'Login Error on {url}: {r.status_code} {r.text}'
            if self.__logger:
                self.__logger.error(error_message)
            raise CSRestAPIException(error_message, r.status_code, r.text, url)

        return bearer_token

    def __pretty_print_POST(self, req: requests.PreparedRequest) -> None:
        """Pretty Print request to log

        Args:
            req (PreparedRequest):
                The request instance.

        Returns:
            None

        """
        if self.__logger:
            self.__logger.debug('{}\n{}\r\n{}\r\n\r\n{}'.format(
                '-----------REQUEST-----------',
                req.method + ' ' + req.url,
                '\r\n'.join('{}: {}'.format(k, v) for k, v in req.headers.items()),
                req.body,
            ))

    def __pretty_print_GET(self, req: requests.PreparedRequest) -> None:
        """Pretty Print request to log

        Args:
            req (PreparedRequest):
                The request instance.

        Returns:
            None

        """
        if self.__logger:
            self.__logger.debug('{}\n{}\r\n{}\r\n'.format(
                '-----------REQUEST-----------',
                req.method + ' ' + req.url,
                '\r\n'.join('{}: {}'.format(k, v) for k, v in req.headers.items())
            ))

    def __response_of(self, r) -> tuple:
        """Get the status code and the body of a response - also if there is no response or if its body cannot be read anymore.

        Args:
            r (Response):
                The response - None if the call did not get any.

        Returns:
            tuple: (status_code, response_text) - both None if there is no response

        """
        if r is None:
            return None, None
        response_text = None
        try:
            response_text = r.text
        except Exception:
            response_text = None
        return r.status_code, response_text

    def __check_url(self, url: str) -> str:
        """Check URL for trailing / and add it if needed.

        Args:
            url (str):
                The URL to be checked.

        Returns:
            str: URL with trailing /

        """
        retval = url
        if retval and retval != '' and len(retval) > 1:
            if retval[-1] != '/':
                retval += '/'
        return retval

    def __obsolete(self, function_name: str, hint: str) -> None:
        """Flag the usage of a function whose REST API endpoint is obsolete. The function is kept for older Content Server versions.

        Args:
            function_name (str):
                The name of the called function.

            hint (str):
                What to use instead.

        Returns:
            None

        """
        message = f'{function_name}() uses an obsolete REST API endpoint. {hint}'
        if self.__logger:
            self.__logger.warning(message)
        warnings.warn(message, DeprecationWarning, stacklevel=3)

    def ping(self, base_url_cs: str) -> dict:
        """Ping Content Server API with GET method.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

        Returns:
            dict: Result of API call. I.e. {'rest_api': [{'build': 2, 'href': 'api/v1', 'version': 1}]}

        """
        error_message = ''
        retval = ''

        # do REST API call to CS
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/ping'
        if self.__apim_enabled:
            apiendpoint = 'v1/ping'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json'}
        if self.__apim_enabled:
            req_headers['Authorization'] = f'Bearer {self.__apim_bearer_token}'
        r = requests.get(url=url, headers=req_headers, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_GET(r.request)

        if r.ok:
            try:
                retval = json.loads(r.text)

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.text}')

            except Exception as innerErr:
                error_message = f'Error in ping() -> {url}: {innerErr}\n{r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, url)
        else:
            error_message = f'Error in ping() -> {url}: {r.status_code} {r.text}'
            if self.__logger:
                self.__logger.error(error_message)
            raise CSRestAPIException(error_message, r.status_code, r.text, url)

        return retval

    def call_get(self, api_url: str, params: dict = None, headers: dict = None) -> str:
        """Generic Call Content Server API with GET method.

        Args:
            api_url (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            params (dict, optional):
                URL parameters as dictionary. I.e. { 'id': node_id } -> ?id=<node_id>

            headers (dict, optional):
                Additional HTTP headers. I.e. { 'Referer': 'http://content-server/otcs/cs.exe/app' }

        Returns:
            str: JSON result of API call

        """
        error_message = ''
        retval = ''

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json'}
        self.__add_auth_headers(req_headers)

        if headers:
            req_headers.update(headers)

        r = requests.get(url=api_url, headers=req_headers, params=params, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_GET(r.request)

        if r.ok:
            try:
                retval = r.text

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.text}')

            except Exception as innerErr:
                error_message = f'Error in call_get() -> {api_url}: {innerErr}\n{r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)
        else:
            if r.status_code == 401:
                error_message = f'Error in call_get() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, r.status_code, r.text, api_url)
            else:
                error_message = f'Error in call_get() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)

        return retval

    def call_post_form_url_encoded(self, api_url: str, params: dict) -> str:
        """Generic Call Content Server API with POST method using Content-Type application/x-www-form-urlencoded.

        Args:
            api_url (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            params (dict):
                POST parameters as dictionary. I.e. { 'id': node_id } -> ?id=<node_id>

        Returns:
            str: JSON result of API call

        """
        error_message = ''
        retval = ''

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/x-www-form-urlencoded'}
        self.__add_auth_headers(req_headers)

        r = requests.post(url=api_url, headers=req_headers, data=params, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            try:
                retval = r.text

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.text}')

            except Exception as innerErr:
                error_message = f'Error in call_post_form_url_encoded() -> {api_url}: {innerErr}\n{r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)
        else:
            if r.status_code == 401:
                error_message = f'Error in call_post_form_url_encoded() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, r.status_code, r.text, api_url)
            else:
                error_message = f'Error in call_post_form_url_encoded() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)

        return retval

    def call_post_form_data(self, api_url: str, params: dict, files: dict) -> str:
        """Generic Call Content Server API with POST method using Content-Type application/form-data.

        Args:
            api_url (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            params (dict):
                POST parameters as dictionary. I.e. { 'id': node_id }

            files (dict):
                FILE parameter as dictionary. I.e. {'file': (remote_filename, open(os.path.join(local_folder, local_filename), 'rb'), 'application/octet-stream')}

        Returns:
            str: JSON result of API call

        """
        error_message = ''
        retval = ''

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent}
        self.__add_auth_headers(req_headers)

        r = requests.post(url=api_url, headers=req_headers, data=params, files=files, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            try:
                retval = r.text

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.text}')

            except Exception as innerErr:
                error_message = f'Error in call_post_form_data() -> {api_url}: {innerErr}\n{r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)
        else:
            if r.status_code == 401:
                error_message = f'Error in call_post_form_data() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, r.status_code, r.text, api_url)
            else:
                error_message = f'Error in call_post_form_data() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)

        return retval

    def call_put(self, api_url: str, params: dict) -> str:
        """Generic Call Content Server API with PUT method.

        Args:
            api_url (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            params (dict):
                POST parameters as dictionary. I.e. { 'id': node_id }

        Returns:
            str: JSON result of API call

        """
        error_message = ''
        retval = ''

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent}
        self.__add_auth_headers(req_headers)

        r = requests.put(url=api_url, headers=req_headers, data=params, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_POST(r.request)

        if r.ok:
            try:
                retval = r.text

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.text}')

            except Exception as innerErr:
                error_message = f'Error in call_put() -> {api_url}: {innerErr}\n{r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)
        else:
            if r.status_code == 401:
                error_message = f'Error in call_put() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, r.status_code, r.text, api_url)
            else:
                error_message = f'Error in call_put() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)

        return retval

    def call_delete(self, api_url: str) -> str:
        """Generic Call Content Server API with DELETE method.

        Args:
            api_url (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

        Returns:
            str: JSON result of API call

        """
        error_message = ''
        retval = ''

        # do REST API call to CS
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json'}
        self.__add_auth_headers(req_headers)

        r = requests.delete(url=api_url, headers=req_headers, verify=self.__verify_ssl, timeout=self.__timeout)

        if self.__logger:
            self.__pretty_print_GET(r.request)

        if r.ok:
            try:
                retval = r.text

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.text}')

            except Exception as innerErr:
                error_message = f'Error in call_delete() -> {api_url}: {innerErr}\n{r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)
        else:
            if r.status_code == 401:
                error_message = f'Error in call_delete() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, r.status_code, r.text, api_url)
            else:
                error_message = f'Error in call_delete() -> {api_url}: {r.status_code} {r.text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, r.status_code, r.text, api_url)

        return retval

    def server_info(self, base_url_cs: str) -> dict:
        """ Get Server Information and Configuration.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

        Returns:
            dict: information about server: { 'mobile': {}, 'server': {}, 'sessions': {}, 'smartUIConfig': {}, 'viewer': {}}

        """
        if self.__logger:
            self.__logger.debug(f'server_info() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/serverinfo'
        if self.__apim_enabled:
            apiendpoint = 'v1/serverinfo'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {}

        res = self.call_get(url, params)

        retval = json.loads(res)

        if self.__logger:
            self.__logger.debug(f'server_info() finished: {retval}')

        return retval

    def node_get(self, base_url_cs: str, node_id: int, filter_properties: list, load_categories: bool, load_permissions: bool, load_classifications: bool) -> dict:
        """ Get Node Information - optionally include property filter, load category information, load permissions, load classifications.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

            filter_properties (list):
                The List to fetch only certain properties. I.e. ['id', 'name'] or ['id', 'name', 'type', 'type_name', 'name_multilingual', 'description_multilingual'] or [] for all properties

            load_categories (bool):
                Optionally load categories of node.

            load_permissions (bool):
                Optionally load permissions of node.

            load_classifications (bool):
                Optionally load classifications of node.

        Returns:
            dict: node information with structure: { 'properties': {}, 'categories': [], 'permissions': [], 'classifications': []}

        """
        if self.__logger:
            self.__logger.debug(f'node_get() start: {locals()}')
        retval = { 'properties': {}, 'categories': [], 'permissions': { 'owner': {}, 'group': {}, 'public': {}, 'custom': [] }, 'classifications': []}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {}
        if filter_properties and len(filter_properties) > 0:
            if not params.get('fields'):
                params['fields'] = []
            param = 'properties{' + ",".join(filter_properties) + '}'
            params['fields'].append(param)

        if load_categories:
            if not params.get('fields'):
                params['fields'] = []
            param = 'categories'
            params['fields'].append(param)

        if load_permissions:
            if not params.get('fields'):
                params['fields'] = []
            param = 'permissions'
            params['fields'].append(param)
            if not params.get('expand'):
                params['expand'] = []
            params['expand'].append('permissions{right_id}')


        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            item = jres.get('results', {})
            if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                retval['properties'] = item["data"]["properties"]

                if load_categories:
                    retval['categories'] = item["data"].get('categories', [])

                if load_permissions:
                    for perms in item["data"].get('permissions', []):
                        if perms.get('type', ''):
                            if perms['type'] == 'owner':
                                retval['permissions']['owner'] = perms
                            elif perms['type'] == 'group':
                                retval['permissions']['group'] = perms
                            elif perms['type'] == 'public':
                                retval['permissions']['public'] = perms
                            elif perms['type'] == 'custom':
                                retval['permissions']['custom'].append(perms)
                            else:
                                raise Exception(f"Error in node_get() - permission type {perms['type']} is not supported.")

                if load_classifications:
                    try:
                        retval['classifications'] = self.node_classifications_get(base_url_cs, node_id, ['data'])
                    except Exception as innerErr:
                        error_message = f'Error in node_get() while getting classifications -> {innerErr}'
                        if self.__logger:
                            self.__logger.error(error_message)

        if self.__logger:
            self.__logger.debug(f'node_get() finished: {retval}')

        return retval

    def node_create(self, base_url_cs: str, parent_id: int, type_id: int, node_name:str, node_description: str, multi_names: dict, multi_descriptions: dict) -> int:
        """ Create a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            parent_id (int):
                The parent id of container in which the node is created.

            type_id (int):
                The type id of the new node. I.e. 0 for a folder

            node_name (str):
                The name of the new node.

            node_description (str):
                The description of the new node.

            multi_names (dict):
                The names in different languages of the new node. I.e. { 'en': 'name en', 'de': 'name de' }

            multi_descriptions (dict):
                The descriptions in different languages of the new node. I.e. { 'en': 'desc en', 'de': 'desc de' }

        Returns:
            int: the new node id of the uploaded document

        """
        if self.__logger:
            self.__logger.debug(f'node_create() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = {'type': type_id, 'parent_id': parent_id, 'name': node_name}
        if node_description:
            data['description'] = node_description
        if multi_names:
            data['name_multilingual'] = multi_names
        if multi_descriptions:
            data['description_multilingual'] = multi_descriptions

        params = {'body': json.dumps(data)}

        res = self.call_post_form_url_encoded(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', {}) and  jres['results']['data'].get('properties', {}):
            retval = jres['results']['data']['properties'].get('id', -1)

        if self.__logger:
            self.__logger.debug(f'node_create() finished: {retval}')

        return retval

    def node_update(self, base_url_cs: str, node_id: int, new_parent_id: int, new_name: str, new_description: str, new_multi_names: dict, new_multi_descriptions: dict, new_categories_when_moved: dict) -> int:
        """ Generic update of a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node which is updated.

            new_parent_id (int):
                Optional: if set then the node is moved to this new target.

            new_name (str):
                Optional: if set then the name of the node is renamed.

            new_description (str):
                Optional: if set then the description of the node is changed.

            new_multi_names (dict):
                Optional: if set then the names in different languages of the node are renamed. I.e. { 'en': 'name en', 'de': 'name de' }

            new_multi_descriptions (dict):
                Optional: if set then the descriptions in different languages of the node are changed. I.e. { 'en': 'desc en', 'de': 'desc de' }

            new_categories_when_moved (dict):
                Optional: if set then the categories of the node are changed when the node is moved to a new location. I.e. {"6228_2":"hello"} or {"inheritance":0} (selecting ORIGINAL categories inheritance when moved) or {"inheritance":1, "6228_2":"hello"} (selecting DESTINATION categories inheritance and applying a custom value to 6228_2 when moved) or {"inheritance":2, "9830_1":{}, "6228_1":{}} (selecting MERGED categories inheritance and applying default values to 9830_1 and 6228_1)

        Returns:
            int: the node id of the updated node

        """
        if self.__logger:
            self.__logger.debug(f'node_update() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = {}
        if new_parent_id and new_parent_id > 0:
            data['parent_id'] = new_parent_id
        if new_name:
            data['name'] = new_name
        if new_description:
            data['description'] = new_description
        if new_multi_names:
            data['name_multilingual'] = new_multi_names
        if new_multi_descriptions:
            data['description_multilingual'] = new_multi_descriptions
        if new_categories_when_moved:
            if not new_parent_id or not new_parent_id > 0:
                raise Exception(f'Error in node_update(): provide a new parent_id ({new_parent_id}) when applying categories.')
            data['roles'] = { 'categories': new_categories_when_moved }

        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', {}) and  jres['results']['data'].get('properties', {}):
            retval = jres['results']['data']['properties'].get('id', -1)

        if self.__logger:
            self.__logger.debug(f'node_update() finished: {retval}')

        return retval

    def node_update_name(self, base_url_cs: str, node_id: int, new_name: str, new_description: str, new_multi_names: dict, new_multi_descriptions: dict) -> int:
        """ Update the names and descriptions of a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node which is updated.

            new_name (str):
                Optional: if set then the name of the node is renamed.

            new_description (str):
                Optional: if set then the description of the node is changed.

            new_multi_names (dict):
                Optional: if set then the names in different languages of the node are renamed. I.e. { 'en': 'name en', 'de': 'name de' }

            new_multi_descriptions (dict):
                Optional: if set then the descriptions in different languages of the node are changed. I.e. { 'en': 'desc en', 'de': 'desc de' }

        Returns:
            int: the node id of the updated node

        """

        if self.__logger:
            self.__logger.debug(f'node_update_name() start: {locals()}')

        retval = self.node_update(base_url_cs, node_id, 0, new_name, new_description, new_multi_names, new_multi_descriptions, {})

        if self.__logger:
            self.__logger.debug(f'node_update_name() finished: {retval}')

        return retval

    def node_move(self, base_url_cs: str, node_id: int, new_parent_id: int) -> int:
        """ Move a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node which is updated.

            new_parent_id (int):
                The node is moved to this new target.

        Returns:
            int: the node id of the updated node

        """
        if self.__logger:
            self.__logger.debug(f'node_move() start: {locals()}')

        retval = self.node_update(base_url_cs, node_id, new_parent_id, '', '', {}, {}, {})

        if self.__logger:
            self.__logger.debug(f'node_move() finished: {retval}')

        return retval

    def node_move_and_apply_category(self, base_url_cs: str, node_id: int, new_parent_id: int, new_categories_when_moved: dict) -> int:
        """ Move a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node which is updated.

            new_parent_id (int):
                The node is moved to this new target.

            new_categories_when_moved (dict):
                The categories of the node are changed when the node is moved to a new location. I.e. {"6228_2":"hello"} or {"inheritance":0} (selecting ORIGINAL categories inheritance when moved) or {"inheritance":1, "6228_2":"hello"} (selecting DESTINATION categories inheritance and applying a custom value to 6228_2 when moved) or {"inheritance":2, "9830_1":{}, "6228_1":{}} (selecting MERGED categories inheritance and applying default values to 9830_1 and 6228_1)

        Returns:
            int: the node id of the updated node

        """
        if self.__logger:
            self.__logger.debug(f'node_move_and_apply_category() start: {locals()}')

        retval = self.node_update(base_url_cs, node_id, new_parent_id, '', '', {}, {}, new_categories_when_moved)

        if self.__logger:
            self.__logger.debug(f'node_move_and_apply_category() finished: {retval}')

        return retval

    def node_delete(self, base_url_cs: str, node_id: int) -> dict:
        """ Delete a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node id to be deleted.

        Returns:
            dict: the result of the deleted node

        """
        if self.__logger:
            self.__logger.debug(f'node_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'node_delete() finished: {retval}')

        return retval

    def node_download_file(self, base_url_cs: str, node_id: int, node_version: str, local_folder: str, local_filename: str) -> dict:
        """ Download Node Content into a Local File.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

            node_version (str):
                Optionally the version of the node

            local_folder (str):
                The local path to store the file.

            local_filename (str):
                The file name of the document.

        Returns:
            dict: result of download with structure {'message', 'file_size', 'location'}

        """
        if self.__logger:
            self.__logger.debug(f'node_download_file() start: {locals()}')
        retval = { 'message': 'ok' }
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}'
        if node_version != '':
            apiendpoint += f'/versions/{node_version}'
        apiendpoint += '/content'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json'}
        self.__add_auth_headers(req_headers)

        # download content into local file
        r = None
        try:
            with requests.get(url=url, headers=req_headers, stream=True, verify=self.__verify_ssl, timeout=self.__timeout) as r:
                if not r.ok:
                    # read the error message of the server before the connection is closed
                    _ = r.content
                r.raise_for_status()
                file_size = 0
                if self.__logger:
                    self.__pretty_print_GET(r.request)
                with open(os.path.join(local_folder, local_filename), 'wb') as f:
                    for chunk in r.iter_content(chunk_size=8192):
                        # If you have chunk encoded response uncomment if
                        # and set chunk_size parameter to None.
                        # if chunk:
                        file_size += len(chunk)
                        f.write(chunk)

                retval['file_size'] = file_size
                retval['location'] = os.path.join(local_folder, local_filename)

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{retval}')

        except Exception as innerErr:
            # r is not set if the connection failed (i.e. the server is not reachable or the timeout is exceeded)
            status_code, response_text = self.__response_of(r)
            if status_code == 401:
                error_message = f'Error in node_download() - Invalid Ticket -> {url}: {innerErr}\n{response_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, status_code, response_text, url) from innerErr
            else:
                error_message = f'Error in node_download() -> {url}: {innerErr}'
                if response_text is not None:
                    error_message += f'\n{response_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, status_code, response_text, url) from innerErr

        if self.__logger:
            self.__logger.debug(f'node_download_file() finished: {retval}')

        return retval

    def node_download_bytes(self, base_url_cs: str, node_id: int, node_version: str) -> dict:
        """ Download Node Content as Byte Array.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

            node_version (str):
                Optionally the version of the node

        Returns:
            dict: result of download with structure {'message', 'file_size', 'base64' }

        """
        if self.__logger:
            self.__logger.debug(f'node_download_bytes() start: {locals()}')
        retval = { 'message': 'ok' }
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}'
        if node_version != '':
            apiendpoint += f'/versions/{node_version}'
        apiendpoint += '/content'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json'}
        self.__add_auth_headers(req_headers)

        # download content into local file
        r = None
        try:
            with requests.get(url=url, headers=req_headers, stream=True, verify=self.__verify_ssl, timeout=self.__timeout) as r:
                if not r.ok:
                    # read the error message of the server before the connection is closed
                    _ = r.content
                r.raise_for_status()
                file_size = 0
                if self.__logger:
                    self.__pretty_print_GET(r.request)

                b = bytearray()
                for chunk in r.iter_content(chunk_size=8192):
                    # If you have chunk encoded response uncomment if
                    # and set chunk_size parameter to None.
                    # if chunk:
                    file_size += len(chunk)
                    b.extend(chunk)

                retval['file_size'] = file_size
                retval['base64'] = base64.b64encode(b).decode()

                if self.__logger:
                    self.__logger.debug(f'-----------RESPONSE-----------\r\n{retval}')

        except Exception as innerErr:
            # r is not set if the connection failed (i.e. the server is not reachable or the timeout is exceeded)
            status_code, response_text = self.__response_of(r)
            if status_code == 401:
                error_message = f'Error in node_download_bytes() - Invalid Ticket -> {url}: {innerErr}\n{response_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise LoginTimeoutException(error_message, status_code, response_text, url) from innerErr
            else:
                error_message = f'Error in node_download_bytes() -> {url}: {innerErr}'
                if response_text is not None:
                    error_message += f'\n{response_text}'
                if self.__logger:
                    self.__logger.error(error_message)
                raise CSRestAPIException(error_message, status_code, response_text, url) from innerErr

        if self.__logger:
            self.__logger.debug(f'node_download_bytes() finished: {retval}')
        return retval

    def node_upload_file(self, base_url_cs: str, parent_id: int, local_folder: str, local_filename: str, remote_filename: str, categories: dict) -> int:
        """ Upload Document into Content Server from a Local File.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            parent_id (int):
                The parent id of container to which the document is uploaded.

            local_folder (str):
                The local path to store the file.

            local_filename (str):
                The local file name of the document.

            remote_filename (str):
                The remote file name of the document.

            categories (dict):
                Optional categories of the document. I.e. { "30724_2": "2023-03-20" }

        Returns:
            int: the new node id of the uploaded document

        """
        if self.__logger:
            self.__logger.debug(f'node_upload_file() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = { 'type': 144, 'parent_id': parent_id, 'name': remote_filename }
        if categories:
            data['roles'] = { 'categories': categories }
        params = { 'body' : json.dumps(data) }

        files = {'file': (remote_filename, open(os.path.join(local_folder, local_filename), 'rb'), 'application/octet-stream')}

        res = self.call_post_form_data(url, params, files)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', {}) and  jres['results']['data'].get('properties', {}):
            retval = jres['results']['data']['properties'].get('id', -1)

        if self.__logger:
            self.__logger.debug(f'node_upload_file() finished: {retval}')

        return retval

    def node_upload_bytes(self, base_url_cs: str, parent_id: int, content_bytes: bytes, remote_filename: str, categories: dict) -> int:
        """ Upload Document into Content Server as Byte Array.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            parent_id (int):
                The parent id of container to which the document is uploaded.

            content_bytes (bytes):
                The bytearray containing the file's content.

            remote_filename (str):
                The remote file name of the document.

            categories (dict):
                Optional categories of the document. I.e. { "30724_2": "2023-03-20" }

        Returns:
            int: the new node id of the uploaded document

        """
        if self.__logger:
            self.__logger.debug(f'node_upload_bytes() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = { 'type': 144, 'parent_id': parent_id, 'name': remote_filename }
        if categories:
            data['roles'] = { 'categories': categories }
        params = { 'body' : json.dumps(data) }

        files = {'file': (remote_filename, content_bytes, 'application/octet-stream')}

        res = self.call_post_form_data(url, params, files)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', {}) and  jres['results']['data'].get('properties', {}):
            retval = jres['results']['data']['properties'].get('id', -1)

        if self.__logger:
            self.__logger.debug(f'node_upload_bytes() finished: {retval}')

        return retval

    def node_category_add(self, base_url_cs: str, node_id: int, category: dict) -> int:
        """ Apply Category to a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node id to which the category is applied.

            category (dict):
                The category values. I.e. {"category_id":9830} (apply category and use default values) or {"category_id":9830,"9830_2":"new value"} (apply category and set a value) or {"category_id":9830,"9830_3_2_4":["","","new value"]} (apply category and set values in a set of a text field)

        Returns:
            int: the node id of the changed node

        """
        if self.__logger:
            self.__logger.debug(f'node_category_add() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/categories'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/categories'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'body': json.dumps(category)}

        res = self.call_post_form_url_encoded(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_category_add() finished: {retval}')

        return retval

    def node_category_update(self, base_url_cs: str, node_id: int, category_id: int, category: dict) -> int:
        """ Update Category values of a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node id to which the category is applied.

            category_id (int):
                The category id to which the values are applied.

            category (str):
                The category values. I.e. {"category_id":9830} (apply category and use default values) or {"category_id":9830,"9830_2":"new value"} (apply category and set a value) or {"category_id":9830,"9830_3_2_4":["","","new value"]} (apply category and set values in a set of a text field)

        Returns:
            int: the node id of the changed node

        """
        if self.__logger:
            self.__logger.debug(f'node_category_update() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/categories/{category_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/categories/{category_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'body': json.dumps(category)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_category_update() finished: {retval}')

        return retval

    def node_category_delete(self, base_url_cs: str, node_id: int, category_id: int) -> int:
        """ Delete a Category from a Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The node id to which the category is applied.

            category_id (int):
                The category id which is removed from the node.

        Returns:
            int: the node id of the changed node

        """
        if self.__logger:
            self.__logger.debug(f'node_category_delete() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/categories/{category_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/categories/{category_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_category_delete() finished: {retval}')

        return retval

    def node_classifications_get(self, base_url_cs: str, node_id: int, filter_fields: list) -> list:
        """ Get Classifications of Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

            filter_fields (list):
                The List to fetch only certain properties. I.e. ['data']

        Returns:
            list: list of classifications

        """
        if self.__logger:
            self.__logger.debug(f'node_classifications_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/nodes/{node_id}/classifications'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {}
        if filter_fields and len(filter_fields) > 0:
            if not params.get('fields'):
                params['fields'] = []
            for field in filter_fields:
                params['fields'].append(field)

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('data', []):
            for item in jres.get('data', []):
                if filter_fields and len(filter_fields) > 0:
                    if item.get('cell_metadata'):
                        del item['cell_metadata']
                    retval.append(item)

        if self.__logger:
            self.__logger.debug(f'node_classifications_get() finished: {retval}')

        return retval

    def node_classifications_apply(self, base_url_cs: str, node_id: int, apply_to_subitems: bool, classification_ids: list) -> int:
        """ Apply (Update/Delete) Classifications to Node.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

            apply_to_subitems (bool):
                If set, apply the classifications to all sub-items.

            classification_ids (list):
                The List of classifications to be added to the node. I.e. [120571,120570]

        Returns:
            int: the node id of the changed node

        """
        if self.__logger:
            self.__logger.debug(f'node_classifications_apply() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/nodes/{node_id}/classifications'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = { 'apply_to_sub_items': apply_to_subitems, 'class_id': classification_ids}
        params = { 'body': json.dumps(data) }

        res = self.call_post_form_url_encoded(url, params)

        jres = json.loads(res)

        retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_classifications_apply() finished: {retval}')

        return retval

    def nodes_get_details(self, base_url_cs: str, node_ids: list) -> dict:
        """ Get Details of serveral Nodes. Maximum of 250 Node IDs supported.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_ids (list):
                The List of Nodes to get the details

        Returns:
            dict: node information with structure: { '<nodeid1>': {}, '<nodeid2>': {}}

        """
        if self.__logger:
            self.__logger.debug(f'nodes_get_details() start: {locals()}')
        retval = { }
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/list'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = { 'ids': node_ids }
        params = { 'body' : json.dumps(data) }

        res = self.call_post_form_data(url, params, {})

        jres = json.loads(res)

        if jres and jres.get('results', []):
            nodes = jres.get('results', [])
            for node in nodes:
                if node and node.get('data', {}):
                    node_data = node.get('data', {})
                    if node_data and  node_data.get('properties', {}):
                        node_id = node_data['properties'].get('id', -1)
                        if node_id and node_id > 0:
                            retval[node_id] = node_data

        if self.__logger:
            self.__logger.debug(f'nodes_get_details() finished: {retval}')

        return retval

    def subnodes_get(self, base_url_cs: str, node_id: int, filter_properties: list, load_categories: bool, load_permissions: bool, load_classifications: bool, page: int, limit: int = None, sort: str = None, where_name: str = None, where_type = None) -> dict:
        """ Get Sub Nodes - optionally include property filter, load category information, load permissions, load classifications.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Parent Node ID to load the Sub Nodes

            filter_properties (list):
                The List to fetch only certain properties. I.e. ['id', 'name'] or ['id', 'name', 'type', 'type_name', 'name_multilingual', 'description_multilingual'] or [] for all properties

            load_categories (bool):
                Optionally load categories of nodes.

            load_permissions (bool):
                Optionally load permissions of nodes.

            load_classifications (bool):
                Optionally load classifications of nodes.

            page (int):
                The page number to fetch in the results

            limit (int, optional):
                The number of sub nodes per page. None (default) uses 200 - or 20 if categories or permissions and 10 if classifications are loaded.

            sort (str, optional):
                The sort order: asc_ or desc_ followed by a property. I.e. 'asc_name', 'desc_modify_date' or 'asc_type'

            where_name (str, optional):
                Only sub nodes whose name contains this text.

            where_type (int or list, optional):
                Only sub nodes of this type or of these types. I.e. 144 or [0, 144] - use -1 for all containers.

        Returns:
            dict: list of sub nodes with structure: { 'results': [{ 'properties': {}, 'categories': [], 'permissions': [], 'classifications': []}], 'page_total': 0, 'total_count': 0, 'page': 1, 'limit': 200 }
            total_count is the number of all (filtered) sub nodes, limit the page size the server used - Content Server limits the page size itself (i.e. to 100).

        """
        if self.__logger:
            self.__logger.debug(f'subnodes_get() start: {locals()}')
        retval = { 'results': [], 'page_total': 0, 'total_count': 0, 'page': page if page and page > 0 else 1, 'limit': 0 }
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/nodes'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/nodes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        limit_given = limit if limit and limit > 0 else None
        limit = 200

        params = {}
        if filter_properties and len(filter_properties) > 0:
            if not params.get('fields'):
                params['fields'] = []
            param = 'properties{' + ",".join(filter_properties) + '}'
            params['fields'].append(param)

        if load_categories:
            if not params.get('fields'):
                params['fields'] = []
            param = 'categories'
            params['fields'].append(param)
            limit = 20

        if load_permissions:
            if not params.get('fields'):
                params['fields'] = []
            param = 'permissions'
            params['fields'].append(param)
            if not params.get('expand'):
                params['expand'] = []
            params['expand'].append('permissions{right_id}')
            limit = 20

        if load_classifications:
            limit = 10

        if limit_given:
            limit = limit_given

        params['limit'] = limit
        if page and page > 0:
            params['page'] = page

        if sort:
            params['sort'] = sort

        if where_name:
            params['where_name'] = where_name

        if where_type is not None and where_type != '' and where_type != []:
            params['where_type'] = where_type

        retval['limit'] = limit

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', []):
            for item in jres.get('results', []):
                if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                    line = {'properties': item["data"]["properties"], 'categories': [], 'permissions': { 'owner': {}, 'group': {}, 'public': {}, 'custom': [] }, 'classifications': []}

                    if load_categories:
                        line['categories'] = item["data"].get('categories', [])

                    if load_permissions:
                        for perms in item["data"].get('permissions', []):
                            if perms.get('type', ''):
                                if perms['type'] == 'owner':
                                    line['permissions']['owner'] = perms
                                elif perms['type'] == 'group':
                                    line['permissions']['group'] = perms
                                elif perms['type'] == 'public':
                                    line['permissions']['public'] = perms
                                elif perms['type'] == 'custom':
                                    line['permissions']['custom'].append(perms)
                                else:
                                    raise Exception(f"Error in subnodes_get() - permission type {perms['type']} is not supported.")

                    if load_classifications and item["data"]["properties"].get('id'):
                        try:
                            line['classifications'] = self.node_classifications_get(base_url_cs, item["data"]["properties"].get('id'), ['data'])
                        except Exception as innerErr:
                            error_message = f'Error in subnodes_get() while getting classifications -> {item["data"]["properties"]} -> {innerErr}'
                            if self.__logger:
                                self.__logger.error(error_message)

                    retval['results'].append(line)


            if jres.get('collection', {}) and jres['collection'].get('paging', {}) and jres['collection']['paging'].get('page_total'):
                retval['page_total'] = jres['collection']['paging']['page_total']

        if jres and jres.get('collection', {}) and jres['collection'].get('paging', {}):
            paging = jres['collection']['paging']
            if paging.get('total_count') is not None:
                retval['total_count'] = paging['total_count']
            if paging.get('page'):
                retval['page'] = paging['page']
            if paging.get('limit'):
                retval['limit'] = paging['limit']

        if self.__logger:
            self.__logger.debug(f'subnodes_get() finished: {retval}')

        return retval

    def subnodes_filter(self, base_url_cs: str, node_id: int, filter_name: str, filter_container_only: bool, exact_match: bool) -> list:
        """ Filter for specific Sub Nodes. Max 200 entries are returned.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Parent Node ID to load the Sub Nodes

            filter_name (str):
                Filter result on the provided name: I.e. "OTHCM_WS_Employee_Categories"

            filter_container_only (bool):
                Apply filter only on Containers (i.e. Folders).

            exact_match (bool):
                The name is matched fully -> filter out partial matches.

        Returns:
            list: list of sub nodes with structure: [{ 'properties': {'id', 'name'}}]

        """
        if self.__logger:
            self.__logger.debug(f'subnodes_filter() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/nodes'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/nodes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'limit': 200, 'fields': ['properties{id,name}'], 'where_name': filter_name }

        if filter_container_only:
            params['where_type'] = -1

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', []):
            for item in jres.get('results', []):
                if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                    if exact_match and item["data"]["properties"].get('name', '') == filter_name:
                        line = {'properties': item["data"]["properties"]}
                        retval.append(line)
                    elif not exact_match:
                        line = {'properties': item["data"]["properties"]}
                        retval.append(line)

        if self.__logger:
            self.__logger.debug(f'subnodes_filter() finished: {retval}')

        return retval

    def category_definition_get(self, base_url_cs: str, node_id: int) -> dict:
        """ Get Category Definition of a Category.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

        Returns:
            dict: category definition of category with structure: { 'properties': {'id', 'name', 'type', 'type_name'}, 'forms': []}

        """
        if self.__logger:
            self.__logger.debug(f'category_definition_get() start: {locals()}')
        retval = { 'properties': {}, 'forms': []}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        filter_properties = ['id', 'name', 'type', 'type_name']
        params = { }
        if filter_properties and len(filter_properties) > 0:
            if not params.get('fields'):
                params['fields'] = []
            param = 'properties{' + ",".join(filter_properties) + '}'
            params['fields'].append(param)

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            item = jres.get('results', {})
            if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                retval['properties'] = item["data"]["properties"]

                if item["data"]["properties"].get('type') and item["data"]["properties"].get('type') == 131:
                    retval['forms'] = self.specific_get(base_url_cs, node_id)
                else:
                    raise Exception(f'node_id {node_id} was expected to be a Category, but it is a {item["data"]["properties"].get('type_name')}')

        if self.__logger:
            self.__logger.debug(f'category_definition_get() finished: {retval}')

        return retval

    def specific_get(self, base_url_cs: str, node_id: int) -> list:
        """ Get Specific information of Node. I.e. category definition of a category node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to get the information

        Returns:
            list: specific information of node

        """
        if self.__logger:
            self.__logger.debug(f'specific_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = 'api/v1/forms/nodes/properties/specific'
        if self.__apim_enabled:
            apiendpoint = 'v1/forms/nodes/properties/specific'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'id': node_id }
        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('forms', []):
            for item in jres.get('forms', []):
                line = {'fields': {}, 'data': {}}
                if item.get('schema', {}):
                    line['fields'] = item["schema"]
                if item.get('data', {}):
                    line['data'] = item["data"]
                retval.append(line)

        if self.__logger:
            self.__logger.debug(f'specific_get() finished: {retval}')

        return retval

    def category_get_mappings(self, base_url_cs: str, node_id: int) -> dict:
        """ Get Category mappings of the attributes with id and name as a dict object

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID of the category

        Returns:
            dict: dictionaries to map the ids and names of a category attributes with the structure: { 'main_name': '', 'main_id': 0, 'map_names': {}, 'map_ids': {}}

        """
        if self.__logger:
            self.__logger.debug(f'category_get_mappings() start: {locals()}')
        retval = { 'main_name': '', 'main_id': 0, 'map_names': {}, 'map_ids': {}}

        res = self.category_definition_get(base_url_cs, node_id)

        category_name = res.get('properties', {}).get('name')
        category_id = res.get('properties', {}).get('id')

        retval['main_name'] = category_name
        retval['main_id'] = category_id

        for f in res.get('forms', []):
            if f.get('fields') and f.get('fields', {}).get('properties'):
                for prop in f['fields']['properties']:
                    if f['fields']['properties'][prop].get('title'):
                        field_id = f'{prop}'
                        field_name = f['fields']['properties'][prop].get('title')
                        retval['map_names'][field_name] = field_id
                        retval['map_ids'][field_id] = field_name
                        if f['fields']['properties'][prop].get('items') and f['fields']['properties'][prop].get('items', {}).get('properties'):
                            for subprop in f['fields']['properties'][prop]['items']['properties']:
                                if f['fields']['properties'][prop]['items']['properties'][subprop].get('title'):
                                    sub_field_id = f'{subprop}'
                                    sub_field_name = f['fields']['properties'][prop]['items']['properties'][subprop].get('title')
                                    retval['map_names'][f'{field_name}:{sub_field_name}'] = sub_field_id
                                    retval['map_ids'][sub_field_id] = f'{field_name}:{sub_field_name}'

        if self.__logger:
            self.__logger.debug(f'category_get_mappings() finished: {retval}')

        return retval

    def volumes_get(self, base_url_cs: str) -> list:
        """ Get Volumes of Content Server

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

        Returns:
            list: all available volumes of Content Server

        """
        if self.__logger:
            self.__logger.debug(f'volumes_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/volumes'
        if self.__apim_enabled:
            apiendpoint = f'v2/volumes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'fields': ['properties{id,name}']}

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', []):
            for item in jres.get('results', []):
                if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                    line = {'properties': item["data"]["properties"]}
                    retval.append(line)

        if self.__logger:
            self.__logger.debug(f'volumes_get() finished: {retval}')

        return retval

    def path_to_id(self, base_url_cs: str, cspath: str) -> dict:
        """ Get ID and Name of a Node by Path Information

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            cspath (str):
                The path of the node. I.e. Content Server Categories:SuccessFactors:OTHCM_WS_Employee_Categories:Personal Information

        Returns:
            dict: ID and Name of the last node of the given path

        """
        if self.__logger:
            self.__logger.debug(f'path_to_id() start: {locals()}')
        retval = {}
        if cspath:
            vol_name = ''
            vol_id = 0
            path_lst = cspath.split(':')
            if len(path_lst) > 0:
                vol_name = path_lst[0]

            if vol_name:
                if not self.__volumes_hash or base_url_cs not in self.__volumes_hash:
                    res = self.volumes_get(base_url_cs)
                    self.__volumes_hash[base_url_cs] = {}
                    for item in res:
                        if item.get('properties', {}):
                            line = item["properties"]
                            self.__volumes_hash[base_url_cs][line["name"]] = line["id"]
                            self.__volumes_hash[base_url_cs][line["id"]] = line["name"]

                if vol_name in self.__volumes_hash[base_url_cs]:
                    vol_id = self.__volumes_hash[base_url_cs][vol_name]

            if vol_id > 0:
                if len(path_lst) > 1:
                    cnt = 1
                    parent_node = vol_id
                    for path_item in path_lst[1:]:
                        cnt += 1
                        if cnt < len(path_lst):
                            # container
                            itemres = self.subnodes_filter(base_url_cs, parent_node, path_item, True, True)
                            if len(itemres) > 0 and itemres[0].get('properties'):
                                parent_node = itemres[0]['properties']['id']
                            else:
                                raise Exception(f'Error in path_to_id() -> {path_item} not found in path.')
                        else:
                            # last item -> might be no container
                            itemres = self.subnodes_filter(base_url_cs, parent_node, path_item, False, True)
                            if len(itemres) > 0 and itemres[0].get('properties'):
                                parent_node = itemres[0]['properties']['id']
                                retval = {'id': itemres[0]['properties']['id'], 'name': itemres[0]['properties']['name']}
                            else:
                                raise Exception(f'Error in path_to_id() -> last item {path_item} not found in path.')
                else:
                    retval = {'id': vol_id, 'name': vol_name}

            else:
                raise Exception(f'Error in path_to_id() -> {vol_name} not found in volumes.')
        else:
            raise Exception('Error in path_to_id() -> please provide a valid path with the format: i.e. "Content Server Categories:SuccessFactors:OTHCM_WS_Employee_Categories:Personal Information"')

        if self.__logger:
            self.__logger.debug(f'path_to_id() finished: {retval}')

        return retval

    def member_get(self, base_url_cs: str, group_id: int) -> dict:
        """ Get Information on a Group Member

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            group_id (int):
                The Group ID.

        Returns:
            dict: Details of the Member Group

        """
        if self.__logger:
            self.__logger.debug(f'member_get() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/members/{group_id}'
        if self.__apim_enabled:
            apiendpoint = f'v1/members/{group_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'expand': 'member' }

        res = self.call_get(url, params)

        jres = json.loads(res)

        retval = jres.get('data', {})

        if self.__logger:
            self.__logger.debug(f'member_get() finished: {retval}')

        return retval

    def search(self, base_url_cs: str, search_term: str, sub_type: int, location_node: int, page: int) -> dict:
        """ Search in Content Server

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            search_term (str):
                The search term: I.e. Personal Information

            sub_type (int):
                The sub_type of the node to be searched for: 0=folder, 144=document, 131=category, ...

            location_node (int):
                The location (node_id) to be search in

            page (int):
                The page number to fetch in the results

        Returns:
            dict: found nodes that correspond to the search criteria with structure: { 'results': [{'id', 'name', 'parent_id'}], 'page_total': 0 }

        """
        if self.__logger:
            self.__logger.debug(f'search() start: {locals()}')
        retval = { 'results': [], 'page_total': 0 }
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/search'
        if self.__apim_enabled:
            apiendpoint = f'v2/search'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'body': json.dumps({ 'limit': 100, 'where': f'OTName: "{search_term.replace('"', '\"')}" and OTSubType: {sub_type} and OTLocation: {location_node}' })}

        if page and page > 0:
            params['page'] = page

        res = self.call_post_form_url_encoded(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', []):
            for item in jres.get('results', []):
                if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                    line = {'id': item["data"]["properties"].get("id"), 'name': item["data"]["properties"].get("name"), 'parent_id': item["data"]["properties"].get("parent_id")}
                    retval['results'].append(line)

            if jres.get('collection', {}) and jres['collection'].get('paging', {}) and jres['collection']['paging'].get('page_total'):
                retval['page_total'] = jres['collection']['paging']['page_total']

        if self.__logger:
            self.__logger.debug(f'search() finished: {retval}')
        return retval

    def category_attribute_id_get(self, base_url_cs: str, category_path: str, attribute_name: str) -> dict:
        """ Get ID and Name of a Node by Path Information

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            category_path (str):
                The path of the category. I.e. Content Server Categories:SuccessFactors:OTHCM_WS_Employee_Categories:Personal Information

            attribute_name (str):
                The attribute name inside the category. I.e. 'User ID' or 'Personnel Number'

        Returns:
            dict: ID, Name of the category and Attribute Key of the attribute_name. I.e. {'category_id': 30643, 'category_name': 'Personal Information', 'attribute_key': '30643_26', 'attribute_name': 'User ID'}

        """
        if self.__logger:
            self.__logger.debug(f'category_attribute_id_get() start: {locals()}')
        retval = {}
        if not self.__category_hash or base_url_cs not in self.__category_hash:
            self.__category_hash[base_url_cs] = { 'category_path_to_id': {} }

        if category_path not in self.__category_hash[base_url_cs]['category_path_to_id']:
            res = self.path_to_id(base_url_cs, category_path)
            if res and res.get('id', 0):
                cat_id = res.get('id', 0)
                self.__category_hash[base_url_cs]['category_path_to_id'][category_path] = { 'category_id': cat_id, 'category_name': res.get('name', ''), 'attribute_map': {}}
                res = self.category_get_mappings(base_url_cs, res.get('id', 0))
                if res and res.get('map_names', {}):
                    self.__category_hash[base_url_cs]['category_path_to_id'][category_path]['attribute_map'] = res.get('map_names', {})
                else:
                    raise Exception(f'Error in category_attribute_id_get() -> {category_path} not found. ID = {cat_id}.')
            else:
                raise Exception(f'Error in category_attribute_id_get() -> {category_path} not found. Call to path_to_id() returned an empty result.')

        cat_id = self.__category_hash[base_url_cs]['category_path_to_id'][category_path]['category_id']
        retval['category_id'] = cat_id
        retval['category_name'] = self.__category_hash[base_url_cs]['category_path_to_id'][category_path]['category_name']
        if attribute_name in self.__category_hash[base_url_cs]['category_path_to_id'][category_path]['attribute_map']:
            retval['attribute_key'] = self.__category_hash[base_url_cs]['category_path_to_id'][category_path]['attribute_map'][attribute_name]
            retval['attribute_name'] = attribute_name
        else:
            raise Exception(f'Error in category_attribute_id_get() -> attribute "{attribute_name}" not found in ({cat_id}) {category_path}.')

        if self.__logger:
            self.__logger.debug(f'category_attribute_id_get() finished: {retval}')

        return retval

    def smartdoctypes_get_all(self, base_url_cs: str) -> list:
        """ Get all Smart Document Types of Content Server

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

        Returns:
            list: all available Smart Document Types of Content Server

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctypes_get_all() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {}

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', []):
            retval = jres['results'].get('data', [])

        if self.__logger:
            self.__logger.debug(f'smartdoctypes_get_all() finished: {retval}')

        return retval

    def smartdoctypes_rules_get(self, base_url_cs: str, smartdoctype_id: int) -> list:
        """ Get Rules of a specific Smart Document Type

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            smartdoctype_id (int):
                The Smart Document Type ID to get the details.

        Returns:
            list: Rules for the Smart Document Type

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctypes_rules_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/smartdocumenttypedetails'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/smartdocumenttypedetails'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'smart_document_type_id': smartdoctype_id }

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', []):
            retval = jres['results'].get('data', [])

        if self.__logger:
            self.__logger.debug(f'smartdoctypes_rules_get() finished: {retval}')

        return retval

    def smartdoctype_rule_detail_get(self, base_url_cs: str, rule_id: int) -> list:
        """ Get the details of a specific Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to get the details.

        Returns:
            list: Get Details of the Smart Document Type Rule

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_detail_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {}

        # CS 26.2 and later read the Referer header to build the form of the bot 'createdocument' - without it the response is empty
        res = self.call_get(url, params, {'Referer': urllib.parse.urljoin(base_url, 'app')})

        if res:
            jres = json.loads(res)

            if jres and jres.get('results', {}) and jres['results'].get('forms', []):
                retval = jres['results'].get('forms', [])

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_detail_get() finished: {retval}')

        return retval

    def smartdoctype_add(self, base_url_cs: str, parent_id: int, classification_id: int, smartdoctype_name: str) -> int:
        """ Add a new Smart Document Type

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            parent_id (int):
                The Parent ID of the container in which the Smart Document Type is created.

            classification_id (int):
                The Classification ID the Smart Document Type is referred.

            smartdoctype_name (str):
                The Name of the Smart Document Type.

        Returns:
            int: the ID of the Smart Document Type

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_add() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/nodes'
        if self.__apim_enabled:
            apiendpoint = f'v1/nodes'
        url = urllib.parse.urljoin(base_url, apiendpoint)
        data = {'type': 877, 'type_name': 'Add Smart Document Type', 'container': True, 'parent_id': parent_id, 'inactive': True, 'classificationId': classification_id, 'anchorTitle': '', 'anchorTitleShort': smartdoctype_name, 'name': smartdoctype_name, 'classification': classification_id}
        params = {'body': json.dumps(data)}

        res = self.call_post_form_url_encoded(url, params)

        jres = json.loads(res)
        retval = jres.get('id', -1)

        if self.__logger:
            self.__logger.debug(f'smartdoctype_add() finished: {retval}')

        return retval

    def smartdoctype_workspacetemplate_add(self, base_url_cs: str, smartdoctype_id: int, classification_id: int, workspacetemplate_id: int) -> dict:
        """ Add Workspace Template to a new Smart Document Type

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            smartdoctype_id (int):
                The Node ID of the Smart Document Type.

            classification_id (int):
                The Classification ID the Smart Document Type is referred.

            workspacetemplate_id (int):
                The Workspace Template ID.

        Returns:
            dict: the result of the action. I.e. {'is_othcm_template': True, 'ok': True, 'rule_id': 11, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_workspacetemplate_add() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'smart_document_type_id': smartdoctype_id, 'classification_id': classification_id, 'template_id': workspacetemplate_id}

        res = self.call_post_form_data(url, params, {})

        jres = json.loads(res)
        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_workspacetemplate_add() finished: {retval}')

        return retval

    def smartdoctype_rule_context_save(self, base_url_cs: str, rule_id: int, based_on_category_id: int, location_id: int, bot_action: str = 'update', additional_category_ids: list = None) -> dict:
        """ Add/update the Set Context tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            based_on_category_id (int):
                The Category ID for the document metadata. I.e. default category can be found under: Content Server Categories:Document Types:Document Type Details

            location_id (int):
                The Target Location ID in the workspace template.

            bot_action (str, optional):
                The action: use 'add' to create the tab or 'update' to update the values. Default is 'update' - the tab is created together with the rule.

            additional_category_ids (list, optional):
                Further Category IDs for the document metadata. Used by CS 26.4 and later - older versions ignore it.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200, 'updatedAttributeIds': [2], 'updatedAttributeNames': ['Date of Origin']}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_context_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/context'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/context'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        # 'additional_categories' is a required parameter in CS 26.4 and later
        additional_categories = [str(cat_id) for cat_id in additional_category_ids] if additional_category_ids else ['']
        data = {'location': location_id, 'based_on_category': str(based_on_category_id), 'additional_categories': additional_categories, 'rule_expression': {'expressionText': '', 'expressionData': [], 'expressionDataKey': ''}, 'mimetype': [''], 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_context_save() finished: {retval}')

        return retval

    def smartdoctype_rule_mandatory_save(self, base_url_cs: str, rule_id: int, is_mandatory: bool, bot_action: str) -> dict:
        """ Add/update the Make Mandatory tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            is_mandatory (bool):
                The mandatory flag to be set.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_mandatory_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/makemandatory'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/makemandatory'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = {'mandatory': is_mandatory, 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_mandatory_save() finished: {retval}')

        return retval

    def smartdoctype_rule_mandatory_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Make Mandatory tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_mandatory_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/makemandatory'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/makemandatory'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_mandatory_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_documentexpiration_save(self, base_url_cs: str, rule_id: int, validity_required: bool, based_on_attribute: int, num_years: int, num_months: int, bot_action: str, expiration_attribute: int = 0) -> dict:
        """ Add/update the Check Document Expiration tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            validity_required (bool):
                Is Validity Check Reqired.

            based_on_attribute (int):
                Attribute Number for i.e. Date Of Origin to calculate the expiration date. I.e. 2 if default "Category Document Type" Details is used.

            num_years (int):
                Number of years validity.

            num_months (int):
                Number of months validity.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

            expiration_attribute (int, optional):
                Attribute Number which receives the calculated expiration date. I.e. 3 for "Document expiration date" if default Category "Document Type Details" is used. Used by CS 26.4 and later - older versions ignore it.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200, 'updatedAttributeIds': [2], 'updatedAttributeNames': ['Date of Origin']}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_documentexpiration_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/completenesscheck'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/completenesscheck'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        # 'expiration_attrid' is a required parameter in CS 26.4 and later
        data = {'validity_required': validity_required, 'based_on_attribute': str(based_on_attribute), 'expiration_attrid': str(expiration_attribute) if expiration_attribute else '', 'validity_years': num_years, 'validity_months': str(num_months), 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_documentexpiration_save() finished: {retval}')

        return retval

    def smartdoctype_rule_documentexpiration_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Check Document Expiration tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_documentexpiration_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/completenesscheck'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/completenesscheck'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_documentexpiration_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_generatedocument_save(self, base_url_cs: str, rule_id: int, is_doc_gen: bool, only_gen_docs_allowed: bool, bot_action: str) -> dict:
        """ Add/update the Generate Document tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            is_doc_gen (bool):
                The document generation flag to be set.

            only_gen_docs_allowed (bool:
                Allow only Generated Documents for Upload.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_generatedocument_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/createdocument'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/createdocument'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = {'docgen': is_doc_gen, 'docgen_upload_only': only_gen_docs_allowed, 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_generatedocument_save() finished: {retval}')

        return retval

    def smartdoctype_rule_generatedocument_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Generate Document tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_generatedocument_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/createdocument'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/createdocument'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_generatedocument_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_allowupload_save(self, base_url_cs: str, rule_id: int, members: list, bot_action: str) -> dict:
        """ Add/update the Allow Upload tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            members (list):
                The list of groups to be set.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowupload_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/uploadcontrol'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/uploadcontrol'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        members_data = []
        for grp in members:
            grp_details = self.member_get(base_url_cs, grp)
            memb = grp_details.copy()
            memb['data'] = {}
            memb['data']['properties'] = grp_details.copy()
            members_data.append(memb)


        data = {'member': members, 'bot_action': bot_action, 'membersData': members_data}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowupload_save() finished: {retval}')

        return retval

    def smartdoctype_rule_allowupload_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Allow Upload tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowupload_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/uploadcontrol'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/uploadcontrol'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowupload_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_uploadapproval_save(self, base_url_cs: str, rule_id: int, review_required: bool, workflow_id: int, wf_roles: list, bot_action: str) -> dict:
        """ Add/update the Upload with Approval tab for a Smart Document Type Rule. An additional Workflow Map is required with the Map > General > Role Implementation being set to Map Based.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            review_required (bool):
                The Review Required flag to be set.

            workflow_id (int):
                The Workflow ID of the Approval Flow.

            wf_roles (list):
                The list of workflow roles to be set. I.e. [{'wfrole': 'Approver', 'member': 2001 }]

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_uploadapproval_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/uploadwithapproval'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/uploadwithapproval'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        role_hash = {}
        for role in wf_roles:
            if role['wfrole'] not in role_hash:
                role_hash[role['wfrole']] = []
            role_hash[role['wfrole']].append(role['member'])

        role_mappings = []
        for role_key in role_hash:
            role_map = { 'workflowRole': role_key, 'member': 0, 'membersData': [] }

            for group_id in role_hash[role_key]:
                # role_map['member'].append(group_id)
                role_map['member'] = group_id
                grp_details = self.member_get(base_url_cs, group_id)
                memb = grp_details.copy()
                memb['data'] = {}
                memb['data']['properties'] = grp_details.copy()
                role_map['membersData'].append(memb)

            role_mappings.append(role_map)

        data = {'review_required': review_required, 'review_workflow_location': workflow_id, 'role_mappings': role_mappings, 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_uploadapproval_save() finished: {retval}')

        return retval

    def smartdoctype_rule_uploadapproval_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Upload with Approval tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_uploadapproval_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/uploadwithapproval'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/uploadwithapproval'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_uploadapproval_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_reminder_save(self, base_url_cs: str, rule_id: int, is_reminder: bool, bot_action: str, priority: int = 50, activation: int = 0, activation_unit: int = 1, assignees: list = None, escalation_enabled: bool = False, escalation: int = 0, escalation_unit: int = 1, escalation_when: int = 1, escalation_business_day: bool = False, escalation_changeable: bool = False, escalation_assignees: list = None) -> dict:
        """ Add/update the Reminder tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            is_reminder (bool):
                The document generation flag to be set.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

            priority (int, optional):
                The priority of the reminder: 100 = High, 50 = Medium (default), 0 = Low. Used by CS 26.2 and later - as all following parameters. Older versions ignore them.

            activation (int, optional):
                The number of units after which the reminder gets active. Default is 0.

            activation_unit (int, optional):
                The unit of the activation: 1 = Day(s) (default), 2 = Week(s), 3 = Month(s), 4 = Year(s).

            assignees (list, optional):
                The IDs of the users/groups/roles (of the workspace template) which get the reminder. I.e. [2001]

            escalation_enabled (bool, optional):
                Enable the escalation. Default is False.

            escalation (int, optional):
                The number of units for the escalation. Default is 0.

            escalation_unit (int, optional):
                The unit of the escalation: 1 = Day(s) (default), 2 = Week(s), 3 = Month(s), 4 = Year(s).

            escalation_when (int, optional):
                1 = prior to (default), -1 = after.

            escalation_business_day (bool, optional):
                The escalation date must be a business day. Default is False.

            escalation_changeable (bool, optional):
                The escalation is changeable. Default is False.

            escalation_assignees (list, optional):
                The IDs of the users/groups/roles (of the workspace template) which get the escalation. I.e. [2001]

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reminder_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/reminder'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/reminder'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        assignees = assignees if assignees else []
        escalation_assignees = escalation_assignees if escalation_assignees else []
        members_data = []
        for grp in assignees + [member for member in escalation_assignees if member not in assignees]:
            grp_details = self.member_get(base_url_cs, grp)
            memb = grp_details.copy()
            memb['data'] = {}
            memb['data']['properties'] = grp_details.copy()
            members_data.append(memb)

        # CS 25.4 and prior only read 'rstype' - CS 26.2 and later require the further parameters
        data = {'rstype': is_reminder, 'priority': str(priority), 'activation': str(activation), 'activation_unit': str(activation_unit), 'escalation_enabled': escalation_enabled, 'escalation': str(escalation), 'escalation_unit': str(escalation_unit), 'escalation_when': str(escalation_when), 'escalation_business_day': escalation_business_day, 'escalation_changeable': escalation_changeable, 'member_assignee': assignees, 'member_esc_assignee': escalation_assignees, 'membersData': members_data, 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        if res:
            jres = json.loads(res)
            retval = jres.get('results', {})
        else:
            raise Exception('Missing Permissions to execute this action - check volume Reminders:Successfactors Client - Failed to add Bot "reminder" on template.')

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reminder_save() finished: {retval}')

        return retval

    def smartdoctype_rule_reminder_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Reminder tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reminder_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/reminder'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/reminder'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reminder_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_reviewuploads_save(self, base_url_cs: str, rule_id: int, review_required: bool, review_text: str, members: list, bot_action: str) -> dict:
        """ Add/update the Review Upload tab for a Smart Document Type Rule

        OBSOLETE: the 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_save() instead.
        Since CS 25.4 the bot can be disabled on the system (it is on a fresh CS 26.4 installation); the call is then rejected with 'Review uploads bot is not supported'.
        The function is kept for older Content Server versions.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            review_required (bool):
                The review required flag to be set.

            review_text (str):
                Set the review text.

            members (list):
                The list of groups to be set.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        self.__obsolete('smartdoctype_rule_reviewuploads_save', "The 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_save().")

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reviewuploads_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/reviewoption'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/reviewoption'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        members_data = []
        for grp in members:
            grp_details = self.member_get(base_url_cs, grp)
            memb = grp_details.copy()
            memb['data'] = {}
            memb['data']['properties'] = grp_details.copy()
            members_data.append(memb)

        data = {'review_required': review_required, 'reviewtext': review_text, 'member': members, 'bot_action': bot_action, 'membersData': members_data}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reviewuploads_save() finished: {retval}')

        return retval

    def smartdoctype_rule_reviewuploads_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Review Upload tab from a Smart Document Type Rule

        OBSOLETE: the 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_delete() instead.
        Since CS 25.4 the bot can be disabled on the system (it is on a fresh CS 26.4 installation); the call is then rejected with 'Review uploads bot is not supported'.
        The function is kept for older Content Server versions.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        self.__obsolete('smartdoctype_rule_reviewuploads_delete', "The 'Review uploads' bot is replaced by 'Upload with approval' - use smartdoctype_rule_uploadapproval_delete().")

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reviewuploads_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/reviewoption'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/reviewoption'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_reviewuploads_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_allowdelete_save(self, base_url_cs: str, rule_id: int, members: list, bot_action: str) -> dict:
        """ Add/update the Allow Delete tab for a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            members (list):
                The list of groups to be set.

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowdelete_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/deletecontrol'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/deletecontrol'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        members_data = []
        for grp in members:
            grp_details = self.member_get(base_url_cs, grp)
            memb = grp_details.copy()
            memb['data'] = {}
            memb['data']['properties'] = grp_details.copy()
            members_data.append(memb)

        data = {'member': members, 'bot_action': bot_action, 'membersData': members_data}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowdelete_save() finished: {retval}')

        return retval

    def smartdoctype_rule_allowdelete_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Allow Delete tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowdelete_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/deletecontrol'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/deletecontrol'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_allowdelete_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_deletewithapproval_save(self, base_url_cs: str, rule_id: int, review_required: bool, workflow_id: int, wf_roles: list, bot_action: str) -> dict:
        """ Add/update the Delete with Approval tab for a Smart Document Type Rule. An additional Workflow Map is required with the Map > General > Role Implementation being set to Map Based.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            review_required (bool):
                The Review Required flag to be set.

            workflow_id (int):
                The Workflow ID of the Approval Flow.

            wf_roles (list):
                The list of workflow roles to be set. I.e. [{'wfrole': 'Approver', 'member': 2001 }]

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_deletewithapproval_save() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/deletewithapproval'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/deletewithapproval'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        role_hash = {}
        for role in wf_roles:
            if role['wfrole'] not in role_hash:
                role_hash[role['wfrole']] = []
            role_hash[role['wfrole']].append(role['member'])

        role_mappings = []
        for role_key in role_hash:
            role_map = { 'workflowRole': role_key, 'member': 0, 'membersData': [] }

            for group_id in role_hash[role_key]:
                # role_map['member'].append(group_id)
                role_map['member'] = group_id
                grp_details = self.member_get(base_url_cs, group_id)
                memb = grp_details.copy()
                memb['data'] = {}
                memb['data']['properties'] = grp_details.copy()
                role_map['membersData'].append(memb)

            role_mappings.append(role_map)

        data = {'review_required': review_required, 'review_workflow_location': workflow_id, 'role_mappings': role_mappings, 'bot_action': bot_action}
        params = {'body': json.dumps(data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_deletewithapproval_save() finished: {retval}')

        return retval

    def smartdoctype_rule_deletewithapproval_delete(self, base_url_cs: str, rule_id: int) -> dict:
        """ Delete the Delete with Approval tab from a Smart Document Type Rule

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_deletewithapproval_delete() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/deletewithapproval'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/deletewithapproval'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_deletewithapproval_delete() finished: {retval}')

        return retval

    def smartdoctype_rule_bot_form_get(self, base_url_cs: str, rule_id: int, bot_keys: list, for_create: bool) -> list:
        """ Get the form (data, schema and options) of one or several tabs (bots) of a Smart Document Type Rule.
        Use it to find out which parameters a bot expects on your Content Server version - especially for the bots added in newer versions:
        'signer' (CS 26.2 and later), 'permissions' and 'renamedocument' (CS 26.4 and later).

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to get the forms.

            bot_keys (list):
                The keys of the bots. I.e. ['renamedocument']. Known keys: context, makemandatory, completenesscheck, createdocument, uploadcontrol, uploadwithapproval, reminder, deletecontrol, deletewithapproval, signer, permissions, renamedocument

            for_create (bool):
                True: get the form with the default values to add the bot to the rule. False: get the form of the bots which are already added to the rule.

        Returns:
            list: the forms. I.e. [{'bot_key': 'renamedocument', 'title': 'Rename document', 'data': {'rename_rule_expression': ''}, 'schema': {...}, 'options': {...}}]

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_bot_form_get() start: {locals()}')

        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'bot_key': bot_keys}
        if for_create:
            params['action'] = 'create'

        # CS 26.2 and later read the Referer header to build the form of the bot 'createdocument' - without it the response is empty
        res = self.call_get(url, params, {'Referer': urllib.parse.urljoin(base_url, 'app')})

        if res:
            jres = json.loads(res)

            if jres and jres.get('results', {}) and jres['results'].get('forms', []):
                retval = jres['results'].get('forms', [])

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_bot_form_get() finished: {retval}')

        return retval

    def smartdoctype_rule_bot_save(self, base_url_cs: str, rule_id: int, bot_key: str, data: dict, bot_action: str) -> dict:
        """ Add/update any tab (bot) of a Smart Document Type Rule with the parameters of the bot.
        Use it for bots without an own function: 'signer' (CS 26.2 and later), 'permissions' and 'renamedocument' (CS 26.4 and later).
        The expected parameters are returned by smartdoctype_rule_bot_form_get().

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            bot_key (str):
                The key of the bot. I.e. 'renamedocument'

            data (dict):
                The parameters of the bot. I.e. {'rename_rule_expression': ''}

            bot_action (str):
                The action: use 'add' to create the tab or 'update' to update the values.

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_bot_save() start: {locals()}')

        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/{bot_key}'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/{bot_key}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        bot_data = data.copy() if data else {}
        bot_data['bot_action'] = bot_action

        params = {'body': json.dumps(bot_data)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_bot_save() finished: {retval}')

        return retval

    def smartdoctype_rule_bot_delete(self, base_url_cs: str, rule_id: int, bot_key: str) -> dict:
        """ Delete any tab (bot) from a Smart Document Type Rule.
        Use it for bots without an own function: 'signer' (CS 26.2 and later), 'permissions' and 'renamedocument' (CS 26.4 and later).

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            rule_id (int):
                The Rule ID to update.

            bot_key (str):
                The key of the bot. I.e. 'renamedocument'

        Returns:
            dict: the result of the action. I.e. {'ok': True, 'statusCode': 200}

        """
        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_bot_delete() start: {locals()}')

        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/smartdocumenttypes/rules/{rule_id}/bots/{bot_key}'
        if self.__apim_enabled:
            apiendpoint = f'v2/smartdocumenttypes/rules/{rule_id}/bots/{bot_key}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'smartdoctype_rule_bot_delete() finished: {retval}')

        return retval

    def businessworkspace_search(self, base_url_cs: str, logical_system: str, bo_type: str, bo_id: str, page: int) -> dict:
        """ Search for a Business Workspace by Business Object Type and ID

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            logical_system (str):
                The Logical System customized under the Connections to Business Applications (External Systems). I.e. SuccessFactors

            bo_type (str):
                The Business Object Type. I.e. sfsf:user or BUS1065

            bo_id (str):
                The Business Object ID. I.e. 2100000

            page (int):
                The page number to fetch in the results

        Returns:
             dict: found businessworkspaces that correspond to the search criteria with structure: { 'results': [{'id', 'name', 'parent_id'}], 'page_total': 0 }

        """
        if self.__logger:
            self.__logger.debug(f'businessworkspace_search() start: {locals()}')
        retval = { 'results': [], 'page_total': 0 }
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/businessworkspaces'
        if self.__apim_enabled:
            apiendpoint = f'v2/businessworkspaces'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'where_ext_system_id': logical_system, 'where_bo_type': bo_type, 'where_bo_id': bo_id, 'expanded_view': 0, 'page': page if page and page > 0 else 1, 'limit': 200 }

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', []):
            for item in jres.get('results', []):
                if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                    line = {'id': item["data"]["properties"].get("id"), 'name': item["data"]["properties"].get("name"), 'parent_id': item["data"]["properties"].get("parent_id")}
                    retval['results'].append(line)

            if jres.get('paging', {}):
                retval['page_total'] = jres['paging'].get('page_total', 0)

        if self.__logger:
            self.__logger.debug(f'businessworkspace_search() finished: {retval}')

        return retval

    def businessworkspace_smartdoctypes_get(self, base_url_cs: str, bws_id: int) -> list:
        """ Get available Smart Document Types of Business Workspace

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            bws_id (str):
                The Node ID of the Business Workspace

        Returns:
             list: available Smart Document Types of the requested Business Workspace: [{ 'classification_id': 0, 'classification_name': '', 'classification_description': '', 'category_id': 0, 'location': '', 'document_generation': false, 'required': false, 'template_id': 0 }]

        """
        if self.__logger:
            self.__logger.debug(f'businessworkspace_smartdoctypes_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/businessworkspaces/{bws_id}/doctypes'
        if self.__apim_enabled:
            apiendpoint = f'v2/businessworkspaces/{bws_id}/doctypes'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'skip_validation': False, 'document_type_rule': True, 'document_generation_only': False, 'sort_by': 'DocumentType', 'parent_id': bws_id, 'filter_by_location': True }

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', []):
            for item in jres.get('results', []):
                if item.get('data', {}) and item.get('data', {}).get('properties', {}):
                    line = {'classification_id': item["data"]["properties"].get("classification_id"), 'classification_name': item["data"]["properties"].get("classification_name"), 'classification_description': item["data"]["properties"].get("classification_description"), 'category_id': item["data"]["properties"].get("category_id"), 'location': item["data"]["properties"].get("location"), 'document_generation': item["data"]["properties"].get("document_generation"), 'required': item["data"]["properties"].get("required"), 'template_id': item["data"]["properties"].get("template_id")}
                    if 'category_ids' in item["data"]["properties"]:
                        # CS 26.4 and later: the based on category and the additional categories of the document type
                        line['category_ids'] = item["data"]["properties"].get("category_ids")
                    retval.append(line)

        if self.__logger:
            self.__logger.debug(f'businessworkspace_smartdoctypes_get() finished: {retval}')

        return retval

    def businessworkspace_categorydefinition_for_upload_get(self, base_url_cs: str, bws_id: int, category_id: int) -> list:
        """ Get Category Form for Uploading File into Business Workspace

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            bws_id (str):
                The Node ID of the Business Workspace

            category_id (str):
                The Node ID of the Category which is applied. Get it from businessworkspace_smartdoctypes_get()

        Returns:
             list: form fields of the category definition: [ { data: { category_id: 6002, '6002_2': null }, options: { fields: {}}, form: {}} }, schema: { properties: {}}, type: 'object' } } ]

        """
        if self.__logger:
            self.__logger.debug(f'businessworkspace_categorydefinition_for_upload_get() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/forms/nodes/categories/create'
        if self.__apim_enabled:
            apiendpoint = f'v1/forms/nodes/categories/create'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'id': bws_id, 'category_id': category_id }

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('forms', []):
            retval = jres.get('forms', [])

        if self.__logger:
            self.__logger.debug(f'businessworkspace_categorydefinition_for_upload_get() finished: {retval}')

        return retval

    def businessworkspace_hr_upload_file_depricated(self, base_url_cs: str, logical_system: str, bo_type: str, bo_id: str, local_folder: str, local_filename: str, remote_filename: str, document_type: str, date_of_origin: datetime) -> int:
        """ Upload Document into HR workspace from a Local File. Used in CS Version 24.2 and prior.

        OBSOLETE: one-shot endpoint v2/businessobjects/<logical_system>/<bo_type>/<bo_id>/hrdocuments. It is still available in CS 26.4,
        but businessworkspace_hr_upload_file() is the way to go since CS 24.3.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            logical_system (str):
                The Logical System customized under the Connections to Business Applications (External Systems). I.e. SuccessFactors

            bo_type (str):
                The Business Object Type. I.e. sfsf:user or BUS1065

            bo_id (str):
                The Business Object ID. I.e. 2100000

            local_folder (str):
                The local path to store the file.

            local_filename (str):
                The local file name of the document.

            remote_filename (str):
                The remote file name of the document.

            document_type (str):
                The document type (name of classification) of the document. I.e. 'Application Document'

            date_of_origin (datetime):
                The date of origin of the document.

        Returns:
            int: the new node id of the uploaded document

        """
        self.__obsolete('businessworkspace_hr_upload_file_depricated', 'Use businessworkspace_hr_upload_file() for CS 24.3 and later.')

        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_file_depricated() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/businessobjects/{logical_system}/{bo_type}/{bo_id}/hrdocuments'
        if self.__apim_enabled:
            apiendpoint = f'v2/businessobjects/{logical_system}/{bo_type}/{bo_id}/hrdocuments'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'doc_type': document_type, 'date_of_origin': date_of_origin.isoformat() }

        files = {'file': (remote_filename, open(os.path.join(local_folder, local_filename), 'rb'), 'application/octet-stream')}

        res = self.call_post_form_data(url, params, files)

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            retval = jres['results'].get('nodeID', -1)

        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_file_depricated() finished: {retval}')

        return retval

    def businessworkspace_hr_upload_bytes_depricated(self, base_url_cs: str, logical_system: str, bo_type: str, bo_id: str, content_bytes: bytes, remote_filename: str, document_type: str, date_of_origin: datetime) -> int:
        """ Upload Document into HR workspace as Byte Array. Used in CS Version 24.2 and prior.

        OBSOLETE: one-shot endpoint v2/businessobjects/<logical_system>/<bo_type>/<bo_id>/hrdocuments. It is still available in CS 26.4,
        but businessworkspace_hr_upload_bytes() is the way to go since CS 24.3.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            logical_system (str):
                The Logical System customized under the Connections to Business Applications (External Systems). I.e. SuccessFactors

            bo_type (str):
                The Business Object Type. I.e. sfsf:user or BUS1065

            bo_id (str):
                The Business Object ID. I.e. 2100000

            content_bytes (bytes):
                The bytearray containing the file's content.

            remote_filename (str):
                The remote file name of the document.

            document_type (str):
                The document type (name of classification) of the document. I.e. 'Application Document'

            date_of_origin (datetime):
                The date of origin of the document.

        Returns:
            int: the new node id of the uploaded document

        """
        self.__obsolete('businessworkspace_hr_upload_bytes_depricated', 'Use businessworkspace_hr_upload_bytes() for CS 24.3 and later.')

        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_bytes_depricated() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/businessobjects/{logical_system}/{bo_type}/{bo_id}/hrdocuments'
        if self.__apim_enabled:
            apiendpoint = f'v2/businessobjects/{logical_system}/{bo_type}/{bo_id}/hrdocuments'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'doc_type': document_type, 'date_of_origin': date_of_origin.isoformat() }

        files = {'file': (remote_filename, content_bytes, 'application/octet-stream')}

        res = self.call_post_form_data(url, params, files)

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            retval = jres['results'].get('nodeID', -1)

        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_bytes_depricated() finished: {retval}')

        return retval

    def businessworkspace_hr_upload_file(self, base_url_cs: str, bws_id: int, local_folder: str, local_filename: str, remote_filename: str, classification_id: int, category_id: int, category: dict) -> int:
        """ Upload Document into HR workspace from a Local File. Used in CS Version 24.3 and later.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            bws_id (str):
                The NodeID of the Business Workspace.

            local_folder (str):
                The local path to store the file.

            local_filename (str):
                The local file name of the document.

            remote_filename (str):
                The remote file name of the document.

            classification_id (int):
                The Node ID of the document type (ID of classification) of the document.

            category_id (int):
                The Node ID of the category (containing the Date Of Origin) of the document.

            category (dict):
                The category containing usually the date of origin of the document. I.e. { "6002_2": "2025-02-15T00:00:00Z"}

        Returns:
            int: the new node id of the uploaded document

        """
        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_file() start: {locals()}')

        retval = -1

        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/businessworkspace/preview'
        if self.__apim_enabled:
            apiendpoint = f'v2/businessworkspace/preview'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'bw_id': bws_id }

        files = {'file': (remote_filename, open(os.path.join(local_folder, local_filename), 'rb'), 'application/octet-stream')}

        res = self.call_post_form_data(url, params, files)

        jres = json.loads(res)
        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_file() preview finished: {jres}')

        if jres and jres.get('results', {}):
            retval = jres['results'].get('docNodeId', -1)

        if retval > 0:
            apiendpoint = f'api/v2/businessworkspace/{bws_id}/postupload'
            if self.__apim_enabled:
                apiendpoint = f'v2/businessworkspace/{bws_id}/postupload'
            url = urllib.parse.urljoin(base_url, apiendpoint)

            params = {'docNodeId': retval, 'classification_id': classification_id, 'document_name': remote_filename }

            res = self.call_put(url, params)

            jres = json.loads(res)

            if jres and jres.get('results', {}):
                if jres['results'].get('ok', False) and jres['results'].get('errMsg', '') == '':
                    if self.__logger:
                        self.__logger.debug(f'businessworkspace_hr_upload_file() postupload - successfully applied classification')
                else:
                    error_message = f"Error in businessworkspace_hr_upload_file() postupload -> the classification was not applied successfully: {jres['results'].get('errMsg', '')}"
                    if self.__logger:
                        self.__logger.error(error_message)

                    if retval > 0:
                        try:
                            # clean up 999 Inbox folder
                            self.node_delete(base_url_cs, retval)
                            retval = -1
                        except Exception as innerErr:
                            error_message2 = f'Error in businessworkspace_hr_upload_file() postupload - cleanup failed: the file could not deleted from 999 Inbox: {innerErr}.'
                            if self.__logger:
                                self.__logger.error(error_message2)

                    raise Exception(error_message)

            if self.__logger:
                self.__logger.debug(f'businessworkspace_hr_upload_file() postupload finished: {jres}')

            if category:
                res = self.node_category_update(base_url_cs, retval, category_id, category)
                if self.__logger:
                    self.__logger.debug(f'businessworkspace_hr_upload_file() -> node_category_add() finished: {res}')

            if self.__logger:
                self.__logger.debug(f'businessworkspace_hr_upload_file() finished: {retval}')

        else:
            error_message = f'Error in businessworkspace_hr_upload_file() -> the file upload did not return a valid node Id: {res}'
            if self.__logger:
                self.__logger.error(error_message)
            raise Exception(error_message)

        return retval

    def businessworkspace_hr_upload_bytes(self, base_url_cs: str, bws_id: int, content_bytes: bytes, remote_filename: str, classification_id: int, category_id: int, category: dict) -> int:
        """ Upload Document into HR workspace as Byte Array. Used in CS Version 24.3 and later.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            bws_id (str):
                The NodeID of the Business Workspace.

            content_bytes (bytes):
                The bytearray containing the file's content.

            remote_filename (str):
                The remote file name of the document.

            classification_id (int):
                The Node ID of the document type (ID of classification) of the document.

            category_id (int):
                The Node ID of the category (containing the Date Of Origin) of the document.

            category (dict):
                The category containing usually the date of origin of the document. I.e. { "6002_2": "2025-02-15T00:00:00Z"}

        Returns:
            int: the new node id of the uploaded document

        """
        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_bytes() start: {locals()}')

        retval = -1

        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/businessworkspace/preview'
        if self.__apim_enabled:
            apiendpoint = f'v2/businessworkspace/preview'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'bw_id': bws_id }

        files = {'file': (remote_filename, content_bytes, 'application/octet-stream')}

        res = self.call_post_form_data(url, params, files)

        jres = json.loads(res)
        if self.__logger:
            self.__logger.debug(f'businessworkspace_hr_upload_bytes() preview finished: {jres}')

        if jres and jres.get('results', {}):
            retval = jres['results'].get('docNodeId', -1)

        if retval > 0:
            apiendpoint = f'api/v2/businessworkspace/{bws_id}/postupload'
            if self.__apim_enabled:
                apiendpoint = f'v2/businessworkspace/{bws_id}/postupload'
            url = urllib.parse.urljoin(base_url, apiendpoint)

            params = {'docNodeId': retval, 'classification_id': classification_id, 'document_name': remote_filename }

            res = self.call_put(url, params)

            jres = json.loads(res)

            if jres and jres.get('results', {}):
                if jres['results'].get('ok', False) and jres['results'].get('errMsg', '') == '':
                    if self.__logger:
                        self.__logger.debug(f'businessworkspace_hr_upload_bytes() postupload - successfully applied classification')
                else:
                    error_message = f"Error in businessworkspace_hr_upload_bytes() postupload -> the classification was not applied successfully: {jres['results'].get('errMsg', '')}"
                    if self.__logger:
                        self.__logger.error(error_message)

                    if retval > 0:
                        try:
                            # clean up 999 Inbox folder
                            self.node_delete(base_url_cs, retval)
                            retval = -1
                        except Exception as innerErr:
                            error_message2 = f'Error in businessworkspace_hr_upload_file() postupload - cleanup failed: the file could not deleted from 999 Inbox: {innerErr}.'
                            if self.__logger:
                                self.__logger.error(error_message2)

                    raise Exception(error_message)

            if self.__logger:
                self.__logger.debug(f'businessworkspace_hr_upload_bytes() postupload finished: {jres}')

            if category:
                res = self.node_category_update(base_url_cs, retval, category_id, category)
                if self.__logger:
                    self.__logger.debug(f'businessworkspace_hr_upload_bytes() -> node_category_add() finished: {res}')

            if self.__logger:
                self.__logger.debug(f'businessworkspace_hr_upload_bytes() finished: {retval}')

        else:
            error_message = f'Error in businessworkspace_hr_upload_bytes() -> the file upload did not return a valid node Id: {res}'
            if self.__logger:
                self.__logger.error(error_message)
            raise Exception(error_message)

        return retval

    def node_permissions_owner_apply(self, base_url_cs: str, node_id: int, new_perms: dict) -> int:
        """ Apply the Owner Permissions to a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

            new_perms (dict):
                The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "right_id": 1000, "apply_to":0 }
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_owner_apply() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/owner'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/owner'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'body': json.dumps(new_perms)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_owner_apply() finished: {retval}')

        return retval

    def node_permissions_owner_delete(self, base_url_cs: str, node_id: int) -> int:
        """ Delete the Owner Permissions from a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_owner_delete() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/owner'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/owner'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_owner_delete() finished: {retval}')

        return retval

    def node_permissions_group_apply(self, base_url_cs: str, node_id: int, new_perms: dict) -> int:
        """ Apply the Group Permissions to a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

            new_perms (dict):
                The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "right_id": 2001, "apply_to":0 }
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_group_apply() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/group'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/group'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'body': json.dumps(new_perms)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_group_apply() finished: {retval}')

        return retval

    def node_permissions_group_delete(self, base_url_cs: str, node_id: int) -> int:
        """ Delete the Group Permissions from a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_group_delete() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/group'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/group'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_group_delete() finished: {retval}')

        return retval

    def node_permissions_public_apply(self, base_url_cs: str, node_id: int, new_perms: dict) -> int:
        """ Apply the Public Permissions to a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

            new_perms (dict):
                The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "apply_to":0 }
                There is no "right_id" as it is public.
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_public_apply() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/public'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/public'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'body': json.dumps(new_perms)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_public_apply() finished: {retval}')

        return retval

    def node_permissions_public_delete(self, base_url_cs: str, node_id: int) -> int:
        """ Delete the Public Permissions from a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_public_delete() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/public'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/public'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_public_delete() finished: {retval}')

        return retval

    def node_permissions_custom_apply(self, base_url_cs: str, node_id: int, new_perms: list) -> int:
        """ Add new Custom Permissions to a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

            new_perms (list):
                The new Permissions. I.e. [{"permissions":["see", "see_contents", "modify"], "right_id": 1001}] or [{"permissions":["see", "see_contents", "modify"], "right_id": 1001, "apply_to": 0}]
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_custom_add() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/custom/bulk'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/custom/bulk'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'permissions_array': json.dumps(new_perms)}

        res = self.call_post_form_url_encoded(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_custom_add() finished: {retval}')

        return retval

    def node_permissions_custom_update(self, base_url_cs: str, node_id: int, right_id: int, new_perms: dict) -> int:
        """ Update the Custom Permissions of a specific Right ID to a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

            right_id (int):
                The Content Server User or Group ID to update.

            new_perms (dict):
                The new Permissions. I.e. { "permissions":["see","see_contents"] } or { "permissions":["see","see_contents"], "apply_to":0 }
                There is no "right_id" in the dict structure here as it is passed as a URL parameter.
                The allowable values for permissions are:
                "see"
                "see_contents"
                "modify"
                "edit_attributes"
                "add_items"
                "reserve"
                "add_major_version"
                "delete_versions"
                "delete"
                "edit_permissions"

                Apply the change to different levels:
                0 This Item
                1 Sub-Items
                2 This Item and Sub-Items
                3 This Item And Immediate Sub-Items

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_custom_update() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/custom/{right_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/custom/{right_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = {'body': json.dumps(new_perms)}

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_custom_update() finished: {retval}')

        return retval

    def node_permissions_custom_delete(self, base_url_cs: str, node_id: int, right_id: int) -> int:
        """ Delete the Custom Permissions of a specific Right ID from a Node

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The Node ID to update.

            right_id (int):
                The Content Server User or Group ID to update.

        Returns:
            int: the Node ID which is updated.

        """
        if self.__logger:
            self.__logger.debug(f'node_permissions_custom_delete() start: {locals()}')
        retval = -1
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/nodes/{node_id}/permissions/custom/{right_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/nodes/{node_id}/permissions/custom/{right_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        res = self.call_delete(url)

        jres = json.loads(res)

        if jres:
            retval = node_id

        if self.__logger:
            self.__logger.debug(f'node_permissions_custom_delete() finished: {retval}')

        return retval

    def webreport_nickname_call(self, base_url_cs: str, nickname: str, params: dict) -> str:
        """ Call WebReport by Nickname and pass Parameters by POST method (form-data)

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            nickname (str):
                The Nickname of the WebReport.

            params (dict):
                The Parameters to be passed to the WebReport. I.e. { "p_name": "name", "p_desc": "description" }

        Returns:
            str: the Result of the WebReport

        """
        if self.__logger:
            self.__logger.debug(f'webreport_nickname_call() start: {locals()}')
        retval = ''
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/webreports/{nickname}'
        if self.__apim_enabled:
            apiendpoint = f'v1/webreports/{nickname}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        if not 'format' in params:
            params['format'] = 'webreport'

        retval = self.call_post_form_data(url, params, {})

        if self.__logger:
            self.__logger.debug(f'webreport_nickname_call() finished: {retval}')

        return retval

    def webreport_nodeid_call(self, base_url_cs: str, node_id: int, params: dict) -> str:
        """ Call WebReport by NodeID and pass Parameters by POST method (form-data)

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The NodeID of the WebReport.

            params (dict):
                The Parameters to be passed to the WebReport. I.e. { "p_name": "name", "p_desc": "description" }

        Returns:
            str: the Result of the WebReport

        """
        if self.__logger:
            self.__logger.debug(f'webreport_nodeid_call() start: {locals()}')
        retval = ''
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/nodes/{node_id}/output'
        if self.__apim_enabled:
            apiendpoint = f'v1/nodes/{node_id}/output'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        if not 'format' in params:
            params['format'] = 'webreport'

        retval = self.call_post_form_data(url, params, {})

        if self.__logger:
            self.__logger.debug(f'webreport_nodeid_call() finished: {retval}')

        return retval

    def __otcs_ticket_for_classic_ui(self, base_url_cs: str) -> str:
        """Get the OTCSTicket for a call of the classic UI. The classic UI accepts the OTCSTicket as cookie LLCookie only.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

        Returns:
            str: the OTCSTicket

        """
        if self.__login_type == LoginType.OTCS_TICKET or self.__login_type == LoginType.APIM_OTCS_TICKET:
            return self.__ticket

        # login with OTDSTicket or Bearer Token: Content Server returns the OTCSTicket of the session in the header of every REST API response
        base_url = self.__check_url(base_url_cs)
        url = urllib.parse.urljoin(base_url, 'api/v1/auth')
        req_headers = {'User-Agent': self.__useragent, 'Content-Type': 'application/json'}
        self.__add_auth_headers(req_headers)
        r = requests.get(url=url, headers=req_headers, verify=self.__verify_ssl, timeout=self.__timeout)
        if self.__logger:
            self.__pretty_print_GET(r.request)

        otcs_ticket = r.headers.get('OTCSTicket', '') if r.ok else ''
        if otcs_ticket:
            self.__remember_secret(otcs_ticket)
            return otcs_ticket

        if r.status_code == 401:
            raise LoginTimeoutException(f'Error in livereport_run() -> {url}: {r.status_code} {r.text}', r.status_code, r.text, url)
        raise CSRestAPIException(f'Error in livereport_run() -> {url}: {r.status_code} - Content Server did not return an OTCSTicket in the response header. It is needed to call the classic URL of the LiveReport.', r.status_code, r.text, url)

    def livereport_run(self, base_url_cs: str, node_id: int, inputs = None) -> dict:
        """ Run a LiveReport and return its result - as if there was a REST API endpoint for it.

        Content Server has no REST API endpoint to run a LiveReport. This function calls the classic URL
        <base_url_cs>?func=ll&objId=<node_id>&objAction=RunReport and reads the result table of the returned page.
        - The call does not use the REST API path (.../api/...). Behind an API gateway (i.e. Azure APIM) the classic URL is normally not published: the function raises a CSRestAPIException which says so.
        - Only LiveReports with the display type 'Auto LiveReport' (table) can be read.
        - Content Server limits the number of rows (Record Limit of the LiveReport): see 'truncated' in the result.
        - The LiveReport is executed: if its SQL statement changes data, the data is changed.

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            node_id (int):
                The NodeID of the LiveReport.

            inputs (dict or list, optional):
                The input values of the LiveReport. As dict by parameter name, I.e. { "inputLabel1": "0", "inputLabel2": "3000" } - a parameter which has its own name in the LiveReport (URL parameter) is passed with this name.
                As list in the order of the inputs, I.e. [ "0", "3000" ] -> inputLabel1, inputLabel2.

        Returns:
            dict: the result of the LiveReport. I.e. {'node_id': 195085, 'title': 'My LiveReport', 'columns': ['dataid', 'name'], 'data': [{'dataid': 2000, 'name': 'Enterprise'}], 'count': 1, 'truncated': False, 'message': ''}
            'data' has one dict per row. Integer columns are returned as int, NULL as None and everything else as str (as shown by Content Server, i.e. dates in the format of the user). A second column with the same name gets the suffix _2.
            'truncated' is True if the Record Limit of the LiveReport was reached - 'message' contains the notice of Content Server.

        """
        if self.__logger:
            self.__logger.debug(f'livereport_run() start: {locals()}')

        # the classic URL: the CGI itself without a trailing slash
        url = base_url_cs.rstrip('/') if base_url_cs else ''
        classic_hint = ('LiveReports are run with the classic URL of Content Server (<cs>?func=ll&objId=<id>&objAction=RunReport) - not with the REST API path (.../api/...). '
                        'Check that this URL is reachable with the given base URL.')
        if self.__apim_enabled:
            classic_hint += ' The login type APIM_OTCS_TICKET calls an API gateway: a gateway normally publishes the REST API paths only, so a LiveReport cannot be run through it. Call Content Server directly or use a WebReport (webreport_nodeid_call) which has the LiveReport as data source.'

        # no nexturl: RunReport does not need it and a value like / is rejected with 'Invalid nextURL' if the check of the nextURL is enabled
        params = {'func': 'll', 'objId': node_id, 'objAction': 'RunReport'}
        if isinstance(inputs, dict):
            for key, value in inputs.items():
                params[str(key)] = '' if value is None else str(value)
        elif isinstance(inputs, (list, tuple)):
            for i, value in enumerate(inputs):
                params[f'inputLabel{i + 1}'] = '' if value is None else str(value)
        elif inputs is not None:
            raise CSRestAPIException(f'Error in livereport_run(): inputs must be a dict or a list - got {type(inputs).__name__}.', None, None, url)

        otcs_ticket = self.__otcs_ticket_for_classic_ui(base_url_cs)
        req_headers = {'User-Agent': self.__useragent, 'Cookie': f'LLCookie={otcs_ticket}'}
        if self.__apim_enabled:
            req_headers['Authorization'] = f'Bearer {self.__apim_bearer_token}'

        r = requests.get(url=url, headers=req_headers, params=params, verify=self.__verify_ssl, timeout=self.__timeout, allow_redirects=False)

        if self.__logger:
            self.__pretty_print_GET(r.request)
            self.__logger.debug(f'-----------RESPONSE-----------\r\n{r.status_code} {r.text}')

        error_message = ''
        login_timeout = False
        if r.status_code in (301, 302, 303, 307, 308):
            location = r.headers.get('Location', '')
            if re.search(r'(?i)otdsws/login|func=ll\.login|func=otdsintegration', location):
                login_timeout = True
                error_message = f'Error in livereport_run() -> {url}: {r.status_code} - Content Server redirects to the login page: the ticket is not valid anymore or it is not accepted.'
            else:
                error_message = f'Error in livereport_run() -> {url}: {r.status_code} - unexpected redirect to {location}. {classic_hint}'
        elif r.status_code == 401:
            login_timeout = True
            error_message = f'Error in livereport_run() -> {url}: {r.status_code} {r.text}' + (f' {classic_hint}' if self.__apim_enabled else '')
        elif not r.ok:
            error_message = f'Error in livereport_run() -> {url}: {r.status_code} - the classic URL did not answer with the LiveReport. {classic_hint}'
        else:
            parsed = _livereport_parse(r.text)
            if parsed['kind'] == 'result':
                retval = {'node_id': node_id, 'title': parsed['title'], 'columns': parsed['columns'], 'data': parsed['data'], 'count': parsed['count'], 'truncated': parsed['truncated'], 'message': parsed['message']}
                if self.__logger:
                    self.__logger.debug(f'livereport_run() finished: {retval}')
                return retval
            elif parsed['kind'] == 'error':
                error_message = f'Error in livereport_run() -> {url}: Content Server answered with an error - {parsed["message"]}'
            elif parsed['kind'] == 'inputs':
                names = ', '.join([f'{x["name"]} ({x["prompt"]})' if x['prompt'] else x['name'] for x in parsed['inputs']])
                error_message = f'Error in livereport_run() -> {url}: the LiveReport needs input values - {names}. Pass all of them with the parameter inputs.'
            elif parsed['kind'] == 'login':
                login_timeout = True
                error_message = f'Error in livereport_run() -> {url}: Content Server answered with the login page: the ticket is not valid anymore or it is not accepted.'
            else:
                title = parsed.get('title', '')
                if 'html' in r.headers.get('Content-Type', '').lower() and 'objAction' in r.text:
                    error_message = f'Error in livereport_run() -> {url}: the page "{title}" has no result table. Only LiveReports with the display type "Auto LiveReport" can be read - change the display type of the LiveReport or use a WebReport (webreport_nodeid_call) which has the LiveReport as data source.'
                else:
                    error_message = f'Error in livereport_run() -> {url}: the answer is not a page of Content Server. {classic_hint}'

        if self.__logger:
            self.__logger.error(error_message)
        if login_timeout:
            raise LoginTimeoutException(error_message, r.status_code, r.text, url)
        raise CSRestAPIException(error_message, r.status_code, r.text, url)

    def workflows_document_get_available(self, base_url_cs: str, parent_id: int, document_id: int) -> list:
        """ Get available Document Workflows

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            parent_id (int):
                The Node ID of the Parent in which the Document is stored.

            document_id (int):
                The Node ID of the Document for which the workflow is looked up for.

        Returns:
            list: available workflows

        """
        if self.__logger:
            self.__logger.debug(f'workflows_document_get_available() start: {locals()}')
        retval = []
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/docworkflows'
        if self.__apim_enabled:
            apiendpoint = f'v2/docworkflows'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'doc_id': document_id, 'parent_id': parent_id }

        res = self.call_get(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}) and jres['results'].get('data', []):
            retval = jres['results'].get('data', [])

        if self.__logger:
            self.__logger.debug(f'workflows_document_get_available() finished: {retval}')

        return retval

    def workflows_document_draft_create(self, base_url_cs: str, workflow_id: int, document_ids: str) -> dict:
        """ Create a new Draft Process for the Document Workflow

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            workflow_id (int):
                The ID of the workflow to be created.

            document_ids (str):
                The Node IDs of the Documents for which the workflow is created. I.e. "130480" or "130480,132743"

        Returns:
            dict: Result of the draftprocess creation. I.e. { "draftprocess_id": 134043, "workflow_type": "1_1" }

        """
        if self.__logger:
            self.__logger.debug(f'workflows_document_draft_create() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/draftprocesses'
        if self.__apim_enabled:
            apiendpoint = f'v2/draftprocesses'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = { 'workflow_id': workflow_id, 'doc_ids': document_ids }
        params = { 'body': json.dumps(data) }

        res = self.call_post_form_data(url, params, {})

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'workflows_document_draft_create() finished: {retval}')

        return retval

    def workflows_document_draft_form_get(self, base_url_cs: str, draft_id: int) -> dict:
        """ Get form for the Draft Process

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            draft_id (int):
                The ID of the Draft Process.

        Returns:
            dict: Result of the form information of the draftprocess. I.e. { 'data': {...}, 'forms': [...] }

        """
        if self.__logger:
            self.__logger.debug(f'workflows_document_draft_form_get() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v1/forms/draftprocesses/update'
        if self.__apim_enabled:
            apiendpoint = f'v1/forms/draftprocesses/update'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        params = { 'draftprocess_id': draft_id }

        res = self.call_get(url, params)

        retval = json.loads(res)

        if self.__logger:
            self.__logger.debug(f'workflows_document_draft_form_get() finished: {retval}')

        return retval

    def workflows_document_draft_initiate(self, base_url_cs: str, draft_id: int, comment: str) -> dict:
        """ Initiate the Draft Process

        Args:
            base_url_cs (str):
                The URL to be called. I.e. http://content-server/otcs/cs.exe

            draft_id (int):
                The ID of the Draft Process.

            comment (str):
                The comment to be applied to the Initiation Draft Process.

        Returns:
            dict: Result of the draftprocess initiation. I.e. {'custom_message': None, 'process_id': 134687, 'WorkID': None, 'WRID': None}

        """
        if self.__logger:
            self.__logger.debug(f'workflows_document_draft_initiate() start: {locals()}')
        retval = {}
        base_url = self.__check_url(base_url_cs)
        apiendpoint = f'api/v2/draftprocesses/{draft_id}'
        if self.__apim_enabled:
            apiendpoint = f'v2/draftprocesses/{draft_id}'
        url = urllib.parse.urljoin(base_url, apiendpoint)

        data = { 'action': 'Initiate', 'comment': comment }
        params = { 'body': json.dumps(data) }

        res = self.call_put(url, params)

        jres = json.loads(res)

        if jres and jres.get('results', {}):
            retval = jres.get('results', {})

        if self.__logger:
            self.__logger.debug(f'workflows_document_draft_initiate() finished: {retval}')

        return retval

