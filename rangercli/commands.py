#!/usr/bin/env python3
#
# Licensed to the Apache Software Foundation (ASF) under one or more
# contributor license agreements.  See the NOTICE file distributed with
# this work for additional information regarding copyright ownership.
# The ASF licenses this file to You under the Apache License, Version 2.0
# (the "License"); you may not use this file except in compliance with
# the License.  You may obtain a copy of the License at
#
# http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
import argparse
import getpass
import itertools
import os
import pprint
import sys
from functools import reduce, partial
from itertools import accumulate
from json.decoder import JSONDecodeError
from typing import Any
from urllib.parse import urlparse, urlunparse

import requests
import urllib3
from apache_ranger.client.ranger_client import *
from apache_ranger.model.ranger_policy import *

COOKIES_FILE = os.environ.get("RANGER_COOKIES_FILE", "/tmp/ranger-cookies.txt")
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

default_list = ["id", "name", "type", "service", "policyItems.users", "policyItems.accesses.type"]


def add_command_options(p, default_json_filename=None):
  p.add_argument('url', help="base cluster cmf or ranger url")

  log_opts = p.add_mutually_exclusive_group()
  # .add_argument("-v", "--verbosity", type=int, choices=[0, 1, 2])
  log_opts.add_argument("-v", "--verbose", action="count", default=0, help="repeat like -vv to increase verbosity")
  log_opts.add_argument("-q", "--quiet", action="store_true")
  p.add_argument('-d', "--debug", action='store_true')

  p.add_argument('-rp', "--ranger-port", nargs='?', help="user to connect with", default='6182')
  p.add_argument('-u', "--user", nargs=1, help="user to connect with", default=argparse.SUPPRESS)
  p.add_argument('-p', "--passwd", nargs='?', help=f""" password to connect with.
                                                        supports stdin or prompting
                                                        e.g. echo 'password' | {sys.argv[0]} login -p""",
                 default=argparse.SUPPRESS)

  if default_json_filename:
    service_policy_opts = p.add_mutually_exclusive_group()
    service_policy_opts.add_argument('-i', "--id", nargs='+', help="ranger entity id e.g. 110")
    service_policy_opts.add_argument('-n', "--name", nargs='+',
                                     help="ranger entity name e.g. \"all - trinouser\"")
    service_policy_opts.add_argument('-f', "--filter", nargs=1, action="store",
                                     help="ranger.SearchFilter like 'policyType=0'"
                                          """ or '{"policyId":110, "policyNamePartial": "trinouser"}'""")

    p.add_argument('-s', "--service-name", nargs=1, help="ranger service name e.g. cm_trino", default=None)
    p.add_argument('-j', "--json", nargs=1, help="json input/output file", default=[default_json_filename])
    p.add_argument('-cj', "--compact", action="store_true", help="compact format the json", default=False)
    p.add_argument('-r', "--raw", action='store_true')
    p.add_argument('-t', "--trim", nargs='?', action='store', default=0, const=50, type=int)
    p.add_argument('-l', "--list", nargs='+', action='store',
                   default=default_list)


def write_json(output, args):
  if args.compact:
    try:
      from customjsonformatter import CompactJsonFormatter
      return json.dumps(output, cls=CompactJsonFormatter, ensure_ascii=False)
    except ImportError:
      pass
  return json.dumps(output, indent=1, ensure_ascii=False)


def compare(k, keys):
  return reduce(lambda x, y: x or y, [k in p for p in keys])


def select_keys(data, keys):
  if isinstance(data, dict):
    return {k: select_keys(v, keys) for k, v in data if compare(k, keys)}
  elif isinstance(data, list):
    def service_info(m, i):
      k, v = i
      if compare(k, keys):
        m[k] = select_keys(v, keys)
      return m

    return [reduce(service_info, x.items(), {}) if isinstance(x, dict) else x for x in data]
  else:
    return data


def _create_lookup_keys(keys):
  return list(map(lambda x: x.split(".") if isinstance(x, str) else x, keys))


def _trim(lv, size):
  return f"{lv[:size-3] + ("..." if len(lv.strip()) > size else "")}" if 3 < size < len(lv) else lv


def _get_raw_values(data):
  if isinstance(data, dict):
    return list(map(lambda v:v, data.values()))
  elif isinstance(data, list):
    return list(map(_get_raw_values, data))
  else:
    return data


def _compress_json_values(v, list_char="\t", trim_sz=0):
  if isinstance(v, dict):
    lv = " | ".join([":".join([_trim(_compress_json_values(nv, ',', trim_sz), trim_sz)]) for k, nv in v.items()])
    return lv
  elif isinstance(v, list):
    return list_char.join([_compress_json_values(e, trim_sz=trim_sz) for e in v])
  else:
    return _trim(str(v), trim_sz)


def _max_length_of_first_level_values(lv):
  assert isinstance(lv, list)
  def max_length(ac, o):
    assert isinstance(o, list)
    for k, v in enumerate(o):
      val_len = len(str(v))
      if ac.get(k, None) is None:
        ac[k] = val_len
        continue
      ac[k] = ac[k] if ac[k] > val_len else val_len
    return ac

  max_cols = list(accumulate(lv, max_length, initial={}))
  return max_cols

def get_left_justified_values(value, max_cols):
  return [_trim(v.strip(), max_cols[i]).ljust(max_cols[i]) if isinstance(v, str) else v for i, v in enumerate(value) ]

def format_json_values(val, args):
  if args.raw:
    val = _get_raw_values(val)
    mx = _max_length_of_first_level_values(val)
    aligned = list(map(lambda x: get_left_justified_values(*x), zip(val, mx)))
    ret = reduce(lambda x, y: x + [_compress_json_values(y, trim_sz=args.trim)] if x is not None else str(y), aligned, [])
    return "\n".join(ret)
  else:
    return f"{pprint.pformat(val, compact=False, sort_dicts=True)}"



def log_json_output(data, args,
                    keys=None):
  always = ["failed", "id/name", "error"]
  if keys is None:
    keys = _create_lookup_keys(args.list + always)

  val = select_keys(data, keys)
  o = format_json_values(val, args)
  log(0, o, args)


class RangerCli(RangerClient):
  def __init__(self, url, auth, args, query_params=None, headers=None):
    super().__init__(url, auth, query_params, headers)
    self.args = args

  def __enter__(self):
    if not os.path.exists(COOKIES_FILE):
      restore_session_cookies(self.session, self.args)
    try:
      with open(COOKIES_FILE, 'r', encoding='UTF-8') as f:
        cookies = requests.utils.cookiejar_from_dict(json.load(f))
        self.session.cookies.update(cookies)
        self.session.auth = None
        log(1, f"cookies set to ${cookies}", self.args)
    except JSONDecodeError as je:
      log(0, f"Unable to load stored cookies from {COOKIES_FILE}. json decode error: {je}", self.args)
      raise je

    self.session.__enter__()
    return self

  def __exit__(self, *args):
    self.session.__exit__(*args)

  def get_ranger_client(self):
    return super()

  def get_service_def_by_id(self, service_def_id):
    try:
      return super().get_service_by_id(service_def_id)
    except RangerServiceException:
      return None

  def find_service_defs(self, _filter=None):
    if _filter is None:
      print(f"[warning] this will download all service definitions. try -f 'serviceTypeDisplayName=xxx' or -n xxx",
            file=sys.stderr)
    return super().find_service_defs(_filter)

  def get_service_by_id(self, service_id):
    try:
      return super().get_service_by_id(service_id)
    except RangerServiceException:
      return None

  def find_services(self, _filter=None):
    if _filter is None:
      print(f"[warning] this will download all services. try -f 'serviceNamePartial=xxx' or -n xxx",
            file=sys.stderr)
    return super().find_services(_filter)

  def get_policy_by_id(self, policy_id):
    try:
      return super().get_policy_by_id(policy_id)
    except RangerServiceException:
      return None

  def update_policy_by_id(self, policy_id, policy):
    try:
      return super().update_policy_by_id(policy_id, policy)
    except Exception as e:
      if self.args.debug:
        log(0, f"[warning] {e}", self.args)
        raise e from None
      return e

  def update_policy(self, service_name, policy_name, policy):
    try:
      return super().update_policy(service_name, policy_name, policy)
    except Exception as e:
      if self.args.debug:
        log(0, f"[warning] {e}", self.args)
        raise e from None
      return e

  def create_service(self, service):
    try:
      return super().create_service(service)
    except Exception as e:
      if self.args.debug:
        log(0, f"[warning] {e}", self.args)
        raise e from None
      return e

  def create_service_def(self, serviceDef):
    try:
      return super().create_service_def(serviceDef)
    except Exception as e:
      if self.args.debug:
        log(0, f"[warning] {e}", self.args)
        raise e from None
      return e


def with_ranger_client(args):
  ranger_url = get_ranger_url(args)
  user = get_optional_arg(args, 'user')
  passwd = get_optional_arg(args, 'passwd')
  ranger_auth = (user, passwd)
  r = RangerCli(ranger_url, ranger_auth, args)
  r.session.verify = False
  return r


def _handle_response(output, args):
  log_json_output(output, args)
  with open(args.json[0], 'w', encoding='UTF-8') as outfile:
    outfile.write(write_json(output, args))
    outfile.flush()


def _append(x, y):
  return x.append(y)


# https://paddy3118.blogspot.com/2013/06/filtering-iterator-into-n-parts-lazily.html
def _partition(items, predicate=Any, n=2):
  return ((lambda i, tee: (item for pred, item in tee if pred == i))(x, t)
          for x, t in enumerate(itertools.tee(((predicate(item), item)
                                               for item in items), n)))
  # return (i for r, i in a if r), (i for r, i in b if not r)


def _get_op_status(g):
  p1, p2 = _partition(g, lambda x: 0 if x[0] is not None else 1)
  o = [x[0] for x in p1]  # successful objects
  failed = [x[1] for x in p2]  # failed lookup tokens
  return o, failed


def _get_entity(args, get_by_id, get_by_name, get_all):
  if args.id is not None:
    gen = zip(map(get_by_id, args.id), args.id)
    ret, failed = _get_op_status(gen)
    if len(failed) > 0:
      log(0, f"{failed} not found", args)
  elif args.name is not None:
    gen = zip(map(get_by_name, args.name), args.name)
    ret, failed = _get_op_status(gen)
    if len(failed) > 0:
      log(0, f"{failed} not found", args)
  else:
    ret = get_all(_decode_filter(args))

  _handle_response(ret, args)


def _create_or_update_entity(args, saved_entities, _by_id, _by_name):
  if args.id is not None:
    se = {p['id']: p for p in saved_entities}
    execute = [(_by_id(aid, se.get(aid)) if se.get(aid, None) else None, aid) for aid in map(int, args.id)]
  else:
    se = {p['name']: p for p in saved_entities}
    names = se.keys() if args.name is None else args.name
    execute = [(_by_name(nm, se.get(nm)) if se.get(nm, None) else None, nm) for nm in names]

  results = _partition(execute, lambda i: 0 if i[0] is None else 1 if not isinstance(i[0], Exception) else 2, 3)
  skipped, success, failed = [list(x) for x in results]
  if args.verbose >= 1:
    log_json_output(success, args)
    log_json_output({"failed": [{"id/name": a, "error": f"{str(e)}"} for e, a in failed]}, args)
    log(0, {"notfound": [a for _, a in skipped]}, args)
  log(0, f"{len(success)} succeeded, {len(failed)} failed, {len(skipped)} notfound", args)


def _create_or_update_service(args, act, eg, _put_by_id, _put_by_name):
  if args.id is None and args.name is None:
    raise ValueError(f"Cannot create or update all {act}(s), requires a service id or name e.g -n {eg}")
  with open(args.json[0], 'r', encoding='UTF-8') as f:
    saved_json = json.load(f)
    _create_or_update_entity(args, saved_json, _put_by_id, _put_by_name)


def _decode_filter(args):
  v = args.filter
  if v is not None:
    v = args.filter[0]
    log(1, v, args)
    if v[0] == '[' or v[0] == '{':
      try:
        ret = json.loads(v)
        log(1, f"decoded filter: {write_json(ret, args)}", args)
        return ret
      except JSONDecodeError as je:
        raise ValueError(f"{je} -- error decoding json value {v[:30]}...")
  return v


def get_service_def(args):
  if (args.id is None or args.name is None) and args.service_name is not None:
    args.name = args.service_name
  with with_ranger_client(args) as client:
    _get_entity(args, client.get_service_def_by_id, client.get_service_def, client.find_service_defs)


def get_service(args):
  if (args.id is None or args.name is None) and args.service_name is not None:
    args.name = args.service_name
  with with_ranger_client(args) as client:
    _get_entity(args, client.get_service_by_id, client.get_service, client.find_services)

def _set_args_list(default_shorter_list, args):
  final_short_list = default_shorter_list if default_shorter_list is not None and args.list[0] != "-" else default_list
  setattr(args, 'list', final_short_list) if default_list in (args.list, final_short_list) else None


def get_policy(args):
  if args.id is None and args.service_name is None:
    raise ValueError(f"cannot download all policies, requires a service name e.g. -s cm_trino")

  service = args.service_name[0] if args.service_name else None
  with with_ranger_client(args) as client:
    _set_args_list(["id", "name"], args)
    _get_entity(args, client.get_policy_by_id,
                partial(client.get_policy, service),
                partial(client.get_policies_in_service, service))


def update_policy(args):
  if args.id is None and args.service_name is None:
    raise ValueError(f"cannot put all policies, requires a service name e.g -s cm_trino")

  with (with_ranger_client(args) as client,
        open(args.json[0], 'r', encoding='UTF-8') as f):
    saved_service_policies = json.load(f)
    _create_or_update_entity(args, saved_service_policies, client.update_policy_by_id,
                             partial(client.update_policy, args.service_name))


def update_service(args):
  with with_ranger_client(args) as client:
    _create_or_update_service(args, "service", "cm_trino", client.update_service_by_id, client.update_service)


def update_service_def(args):
  with with_ranger_client(args) as client:
    _create_or_update_service(args, "service_def", "trino", client.update_service_def_by_id, client.update_service_def)


def create_service(args):
  with with_ranger_client(args) as client:
    create = lambda _, s: client.create_service(s)
    _create_or_update_service(args, "service", "cm_trino", create, create)


def create_service_def(args):
  with with_ranger_client(args) as client:
    create = lambda _, s: client.create_service_def(s)
    _create_or_update_service(args, "service_def", "trino", create, create)


def _list_entity(args):
  keys = _create_lookup_keys(args.list)
  with open(args.json[0], 'r', encoding='UTF-8') as f:
    saved_json = json.load(f)
    val = select_keys(saved_json, keys)
    print(format_json_values(val, args))


def list_policy(args):
  _set_args_list(None, args)
  _list_entity(args)


def list_service(args):
  _list_entity(args)


def list_service_def(args):
  _list_entity(args)


def restore_session_cookies(session, args):
  try:
    log(3, f"location={args.url}", args)
    cookies = login(args)
    session.cookies.update(cookies)
  except Exception as e:
    if args.debug:
      raise
    raise e from None


def login(args):
  url = get_ranger_url(args, "/login")
  log(1, f"logging into {url}", args)
  user = get_optional_arg(args, 'user', raise_user_password_not_found, raise_user_password_not_found)
  passwd = get_optional_arg(args, 'passwd', prompt_for_password, raise_user_password_not_found)
  payload = {
    "username": user,
    "password": passwd,
  }
  response = requests.post(url, data=payload, verify=False, allow_redirects=False)
  if response.status_code != 200:
    raise ValueError(f"login failed: {response.status_code}")
  log(3, f"login response: {response} cookies {response.cookies}", args)

  with open(COOKIES_FILE, 'w+', encoding='UTF-8') as f:
    json.dump(
      requests.utils.dict_from_cookiejar(response.cookies),
      f,
      indent=2,
    )
    f.flush()
    f.seek(0)
    log(0, f"saved login session to {COOKIES_FILE}", args)
    return requests.utils.cookiejar_from_dict(json.load(f))


def get_ranger_url(args, path=""):
  parsed = urlparse(args.url)
  if parsed.hostname is None:
    raise ValueError(f"invalid connect URL {args.url}")

  if parsed.netloc.endswith(args.ranger_port):
    return urlunparse((parsed.scheme, f"{parsed.netloc}", path, "", "", ""))
  else:
    return urlunparse((parsed.scheme, f"{parsed.hostname}:{args.ranger_port}", path, "", "", ""))


def raise_user_password_not_found():
  raise ValueError("Cookies invalid/not-found, User/Password must be supplied for login")


def prompt_for_password():
  if sys.stdin.isatty():
    try:
      return getpass.getpass()
    except KeyboardInterrupt as e:
      raise SystemExit(e) from None
  else:
    return sys.stdin.readline().rstrip()


def log(level, message, args):
  if (not args.quiet) and args.verbose >= level:
    print(message)


__missing_arg = lambda: object()


def get_optional_arg(args, attribute, default=__missing_arg, missing_attr=__missing_arg):
  if hasattr(args, attribute):
    val = getattr(args, attribute)
    if val is None:
      return None if default is __missing_arg else default()
    else:
      return val
  else:
    return None if missing_attr is __missing_arg else missing_attr()


ACTIONS = {
  'get': {
    'service': get_service,
    'servicedef': get_service_def,
    'policy': get_policy
  },
  'update': {
    'service': update_service,
    'servicedef': update_service_def,
    'policy': update_policy
  },
  'create': {
    'service': create_service,
    'servicedef': create_service_def,
  },
  'list': {
    'service': list_service,
    'servicedef': list_service_def,
    'policy': list_policy,
  },
  'login': login
}

epilog = f"""\n\nExample:
         %(prog)s login <url> -u xxx -p

         %(prog)s get  servicedef   <url>  -s trino
         %(prog)s get  service      <url>  -s cm_trino
         %(prog)s get  policy       <url>  -s cm_trino

         %(prog)s create servicedef   <url>   -s trino      # create
         %(prog)s create service      <url>   -s cm_trino
         %(prog)s create policy       <url>   -s cm_trino

         %(prog)s update  policy       <url>   -s cm_trino   # update

         note:
          - <url> can be of form http://<fqdn>:7183/cmf/home or http://<fqdn>:6182
          - for more help use -h with each subcommand
          
         shell-command:          
          for s in 'hive' 'trino' 'hdfs'; do 
            echo $s;
            %(prog)s get servicedef $URL -s $s -j $s-servicedef.json;
            [ $? != 0 ] && break
            %(prog)s get service $URL -s cm_$s -j $s-service.json;
            %(prog)s get policy $URL -s cm_$s -j $s-policy.json;
          done
          """


def main():
  cmd_parser = argparse.ArgumentParser(prog="rangercli", epilog=epilog,
                                       formatter_class=argparse.RawDescriptionHelpFormatter)
  sub_parsers = cmd_parser.add_subparsers(help='further operations', dest='action')

  for a, op in ACTIONS.items():
    sub_parser = sub_parsers.add_parser(a)
    if isinstance(op, dict):
      sub_sub_parsers = sub_parser.add_subparsers(help='further ranger ops', dest='http_action')
      for so, act in op.items():
        sub = sub_sub_parsers.add_parser(so)
        add_command_options(sub, f"{so}.json")
        sub.set_defaults(http_action=act)
    else:
      add_command_options(sub_parser)
      sub_parser.set_defaults(http_action=op)

  if len(sys.argv) == 1:
    cmd_parser.print_help(sys.stderr)
    print()
    sys.exit(1)
  elif len(sys.argv) == 2:
    cmd_parser.parse_args([sys.argv[1], "-h"])

  opts = cmd_parser.parse_args()
  log(2, f"Parsed arguments {opts}", opts)
  try:
    opts.http_action(opts)
  except Exception as e:
    if opts.debug:
      raise
    raise SystemExit(e) from None


if __name__ == '__main__':
  sys.exit(main())
