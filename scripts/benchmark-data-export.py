#!/usr/bin/env python3
"""Compare real export HTTP/worker/download paths on explicitly selected native PG/ES.

Uses an opt-in Rust test. ES requests are read-only apart from temporary PIT handles;
all PostgreSQL writes live in disposable nm_export_bench_* schemas. No CSV is retained.
"""
import argparse
import csv
import datetime
import hashlib
import io
import zoneinfo
import base64
import json
import os
import pathlib
import re
import ssl
import subprocess
import time
import tomllib
import urllib.parse
import urllib.request


def cpu_seconds(pid):
    fields = pathlib.Path(f'/proc/{pid}/stat').read_text().rsplit(')', 1)[1].split()
    return (int(fields[11]) + int(fields[12])) / os.sysconf('SC_CLK_TCK')


def rss_bytes(pid):
    try:
        text = pathlib.Path(f'/proc/{pid}/status').read_text()
        return int(re.search(r'^VmRSS:\s+(\d+)', text, re.M)[1]) * 1024
    except (OSError, TypeError):
        return 0


class Elasticsearch:
    def __init__(self, config):
        es = tomllib.loads(config.read_text())['elasticsearch']
        self.url = es['url'].rstrip('/')
        assert urllib.parse.urlparse(self.url).hostname in ('localhost', '127.0.0.1', '::1')
        self.index = urllib.parse.quote(es['current_endpoint_index'], safe='-_.')
        self.headers = {'Content-Type': 'application/json'}
        if es.get('api_key'):
            self.headers['Authorization'] = 'ApiKey ' + es['api_key']
        elif es.get('username'):
            token = base64.b64encode((es['username'] + ':' + es.get('password', '')).encode()).decode()
            self.headers['Authorization'] = 'Basic ' + token
        ca_file = es.get('ca_certificate_file')
        if ca_file and not pathlib.Path(ca_file).is_absolute():
            ca_file = str(config.parent / ca_file)
        context = ssl.create_default_context(cafile=ca_file)
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), urllib.request.HTTPSHandler(context=context))

    def request(self, path, body=None, method=None):
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(self.url + path, data=data, headers=self.headers, method=method)
        with self.opener.open(request, timeout=180) as response:
            raw = response.read()
        return json.loads(raw), len(raw)

    def metrics(self):
        index, _ = self.request(f'/{self.index}/_stats/search')
        nodes, _ = self.request('/_nodes/stats/jvm?filter_path=nodes.*.jvm.mem.heap_used_in_bytes')
        return dict(index['_all']['primaries']['search'], heap_bytes=sum(n['jvm']['mem']['heap_used_in_bytes'] for n in nodes['nodes'].values()))


def run_case(args, es, label, fields, batch, parallel, iteration):
    binary = args.baseline if label == 'baseline' else args.current
    name = f'{label}-{fields}-b{batch}-p{parallel}-r{iteration}'
    env = dict(os.environ, NM_EXPORT_BENCH_CONFIG=str(args.config), NM_EXPORT_BENCH_DIRECTORY=str(args.csv_directory),
               NM_EXPORT_BENCH_LABEL=label, NM_EXPORT_BENCH_FIELDS=fields, NM_EXPORT_BENCH_BATCH=str(batch),
               NM_EXPORT_BENCH_PARALLEL=str(parallel), NM_EXPORT_BENCH_ITERATIONS='1', NO_PROXY='127.0.0.1,localhost', no_proxy='127.0.0.1,localhost')
    before, cpu = es.metrics(), cpu_seconds(args.es_pid)
    started = time.monotonic()
    log_path = args.output / (name + '.log')
    peak_es = rss_bytes(args.es_pid)
    with log_path.open('w') as output:
        process = subprocess.Popen([str(binary), 'benchmark_native_export_end_to_end', '--ignored', '--nocapture'],
                                   env=env, stdout=output, stderr=subprocess.STDOUT)
        while True:
            peak_es = max(peak_es, rss_bytes(args.es_pid))
            try:
                state = pathlib.Path(f'/proc/{process.pid}/stat').read_text().rsplit(')', 1)[1].split()[0]
            except FileNotFoundError:
                break
            if state == 'Z':
                break
            time.sleep(0.05)
        _, status, usage = os.wait4(process.pid, 0)
        process.returncode = os.waitstatus_to_exitcode(status)
    after = es.metrics()
    log = log_path.read_text()
    if process.returncode:
        # Do not print the whole log: development configuration and data stay local.
        raise RuntimeError(f'{name} failed; inspect {log_path}')
    rows = [json.loads(line.split('EXPORT_BENCH ', 1)[1]) for line in log.splitlines() if 'EXPORT_BENCH {' in line]
    rounds = [json.loads(line.split('EXPORT_ROUND ', 1)[1]) for line in log.splitlines() if 'EXPORT_ROUND {' in line]
    csv_times = {}
    read_modes = {}
    for line in log.splitlines():
        if 'DataExportReadMode' in line or 'DataExportReadFallback' in line:
            identity = re.search(r'\btask_id=([a-f0-9-]+)', line)
            mode = re.search(r'\bmode="?([a-z_]+)', line)
            if identity and mode:
                read_modes[identity[1]] = mode[1]
        if 'DataExportCsvReady' in line:
            def number(key):
                match = re.search(r'\b' + key + r'=(\d+)', line)
                return int(match[1]) if match else None
            identity = re.search(r'\btask_id=([a-f0-9-]+)', line)
            if identity:
                csv_times[identity[1]] = {'csv_ready_ms': number('elapsed_ms'), 'es_http_parse_ms': number('query_ms')}
    assert len(rows) == parallel and len(rounds) == 1
    for row in rows:
        task_id = row.pop('task_id')
        row.update(csv_times.get(task_id, {}))
        row['read_mode'] = read_modes.get(task_id, 'not_reported')
        row['sample'] = iteration
    result = {'name': name, 'rows': rows, 'rounds': rounds,
              'process_elapsed_s': time.monotonic() - started,
              'client_cpu_s': usage.ru_utime + usage.ru_stime, 'client_peak_rss_bytes': usage.ru_maxrss * 1024,
              'es_cpu_s': cpu_seconds(args.es_pid) - cpu, 'es_peak_rss_bytes': peak_es,
              'es_heap_before_bytes': before['heap_bytes'], 'es_heap_after_bytes': after['heap_bytes'],
              'es_search_delta': {k: after[k] - before[k] for k in ('query_total', 'query_time_in_millis', 'fetch_total', 'fetch_time_in_millis')}}
    (args.output / (name + '.json')).write_text(json.dumps(result, indent=2))
    print(json.dumps({'case': name, 'e2e_ms': [round(r['end_to_end_ms'], 1) for r in rows],
                      'es_cpu_s': round(result['es_cpu_s'], 2), 'peak_client_mib': round(result['client_peak_rss_bytes'] / 2**20, 1)}), flush=True)
    return result



def probe_columnar(es, output):
    """Read-only prototype, restricted to three scalar columns; not the production worker."""
    pit, _ = es.request(f'/{es.index}/_pit?keep_alive=5m', method='POST')
    pit_id = pit['id']
    results = []
    expected = None
    try:
        for repetition in range(3):
            modes = ('source', 'docvalues_no_stored') if repetition % 2 == 0 else ('docvalues_no_stored', 'source')
            for mode in modes:
                cursor, rows, transferred, es_took = None, 0, 0, 0
                digest = hashlib.sha256(b'\xef\xbb\xbf')
                buffer = io.StringIO(newline='')
                writer = csv.writer(buffer, quoting=csv.QUOTE_ALL, lineterminator='\r\n')
                writer.writerow(['IP', '端口', '扫描时间'])
                digest.update(buffer.getvalue().encode())
                buffer.seek(0)
                buffer.truncate()
                started, cpu = time.perf_counter(), time.process_time()
                while True:
                    body = {'size': 2000, 'track_total_hits': cursor is None,
                            'pit': {'id': pit_id, 'keep_alive': '5m'},
                            '_source': {'includes': ['ip', 'port', 'last_seen']} if mode == 'source' else False,
                            'query': {'bool': {'filter': [{'term': {'scope_type': 'global'}}, {'term': {'scope_id': 0}}, {'term': {'port': 443}}]}},
                            'sort': [{'last_seen': {'order': 'desc', 'missing': '_last'}}, {'ip': 'asc'}, {'port': 'asc'}, {'endpoint_key': 'asc'}]}
                    if cursor is not None:
                        body['search_after'] = cursor
                    if mode != 'source':
                        body.update(stored_fields='_none_', docvalue_fields=['ip', 'port', {'field': 'last_seen', 'format': 'strict_date_optional_time_nanos'}])
                    value, size = es.request('/_search?allow_partial_search_results=false', body)
                    pit_id = value.get('pit_id', pit_id)
                    assert not value.get('timed_out') and value['_shards']['failed'] == 0
                    if cursor is None:
                        assert 0 < value['hits']['total']['value'] <= 1_000_000
                    hits = value['hits']['hits']
                    transferred += size
                    es_took += value['took']
                    for hit in hits:
                        item = hit['_source'] if mode == 'source' else {k: v[0] for k, v in hit['fields'].items()}
                        observed = datetime.datetime.fromisoformat(item['last_seen']).astimezone(zoneinfo.ZoneInfo('Asia/Shanghai'))
                        writer.writerow([item['ip'], item['port'], observed.strftime('%Y-%m-%d %H:%M:%S')])
                    digest.update(buffer.getvalue().encode())
                    buffer.seek(0)
                    buffer.truncate()
                    rows += len(hits)
                    if len(hits) < 2000:
                        break
                    cursor = hits[-1]['sort']
                result = {'mode': mode, 'repetition': repetition, 'rows': rows, 'response_bytes': transferred,
                          'es_took_ms': es_took, 'elapsed_ms': 1000 * (time.perf_counter() - started),
                          'python_cpu_s': time.process_time() - cpu, 'csv_sha256': digest.hexdigest()}
                identity = (rows, result['csv_sha256'])
                if expected is None:
                    expected = identity
                assert identity == expected, 'columnar output differs; no fast path is safe for this dataset'
                results.append(result)
                print(json.dumps(result), flush=True)
        (output / 'columnar-probe.json').write_text(json.dumps(results, indent=2))
    finally:
        es.request('/_pit', {'id': pit_id}, method='DELETE')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for flag in ('config', 'output'):
        parser.add_argument('--' + flag, type=pathlib.Path, required=True)
    for flag in ('baseline', 'current', 'csv-directory'):
        parser.add_argument('--' + flag, type=pathlib.Path)
    parser.add_argument('--es-pid', type=int)
    parser.add_argument('--columnar-only', action='store_true', help='only compare the three-column read-only prototype')
    parser.add_argument('--scalar-compare', action='store_true', help='compare the scalar fast path, batch sizes, and source-path controls')
    parser.add_argument('--smoke', action='store_true', help='one current single-task sample only')
    args = parser.parse_args()
    for key in ('config', 'baseline', 'current', 'output', 'csv_directory'):
        if getattr(args, key) is not None:
            setattr(args, key, getattr(args, key).resolve())
    args.output.mkdir(parents=True, exist_ok=True)
    if args.columnar_only:
        probe_columnar(Elasticsearch(args.config), args.output)
        return
    if not all((args.baseline, args.current, args.csv_directory, args.es_pid)):
        parser.error('--baseline, --current, --csv-directory and --es-pid are required for the worker benchmark')
    assert args.baseline.is_file() and args.current.is_file() and args.config.is_file()
    args.output.mkdir(parents=True, exist_ok=True)
    args.csv_directory.mkdir(parents=True, exist_ok=True)
    es = Elasticsearch(args.config)
    version, _ = es.request('/')
    stats, _ = es.request(f'/{es.index}/_stats/docs,store')
    info = {'es_version': version['version']['number'], 'index_primary_stats': stats['_all']['primaries'],
            'client_build': 'release opt-level=3', 'query': 'port = 443', 'sort': 'last_seen desc, ip asc, port asc, endpoint_key asc',
            'cache': 'native caches preserved; first sample is not a strict cold-cache test'}
    (args.output / 'environment.json').write_text(json.dumps(info, indent=2))
    results = []
    if args.smoke:
        results.append(run_case(args, es, 'current', 'small', 2000, 1, 0))
    elif args.scalar_compare:
        for iteration in range(3):
            labels = ('baseline', 'current') if iteration % 2 == 0 else ('current', 'baseline')
            for label in labels:
                results.append(run_case(args, es, label, 'scalar', 2000, 1, iteration))
        for fields, batch, parallel in [('scalar', 10000, 1), ('scalar', 100000, 1), ('scalar', 2000, 4), ('small', 2000, 1), ('all', 2000, 1)]:
            for label in ('baseline', 'current'):
                results.append(run_case(args, es, label, fields, batch, parallel, 0))
    else:
        # Counterbalance order instead of always letting current benefit from baseline warming.
        for fields in ('small', 'all'):
            for iteration in range(3):
                labels = ('baseline', 'current') if iteration % 2 == 0 else ('current', 'baseline')
                for label in labels:
                    results.append(run_case(args, es, label, fields, 2000, 1, iteration))
        for label in ('baseline', 'current'):
            results.append(run_case(args, es, label, 'small', 2000, 4, 0))
        for batch in (10000, 100000):
            results.append(run_case(args, es, 'current', 'small', batch, 1, 0))
        for parallel in (4, 8, 16):
            results.append(run_case(args, es, 'current', 'small', 10000, parallel, 0))
    for fields in ('scalar', 'small', 'all'):
        hashes = {r['sha256'] for case in results for r in case['rows'] if r['fields'] == fields}
        assert len(hashes) <= 1, f'{fields}: output changed across versions/batches/concurrency or live source data changed'
    (args.output / 'results.json').write_text(json.dumps(results, indent=2))


if __name__ == '__main__':
    main()
