#!/usr/bin/env python3
"""Validate manually recorded acceptance CSV facts; no networking or evidence acquisition."""
import argparse
from collections import Counter
import csv
from decimal import Decimal, InvalidOperation
import io
import json
from pathlib import Path
import re
import sys

FIELDS=('id','requested_transport','direction','nominal_MiB','exact_bytes','status','actual_transport',
        'duration_seconds','avg_MiB_s','avg_Mbit_s','source_SHA256','destination_SHA256',
        'existing_destination_preserved','cancel_result','loss_result','build_SHA','evidence')
SIZES=(('1',1048576),('16',16777216),('64',67108864),('256',268435456),('390.6',409573786))
EXPECTED={f'{transport}-{direction}-{nominal}':(transport,direction,nominal,size)
          for transport in ('Wi-Fi','LTE') for direction in ('client_to_server','server_to_client')
          for nominal,size in SIZES}
STATUSES=('NOT_RUN','PASS','FAILED','CANCELLED','UNCERTAIN')
NEGATIVE=('NOT_RUN','PRESERVED','FAILED','UNCERTAIN')
PRESERVED=('YES','NO','UNKNOWN','NOT_APPLICABLE')
HASH=re.compile(r'[0-9a-fA-F]{64}\Z')
BUILD=re.compile(r'(?:[0-9a-f]{40}|[0-9a-f]{64})\Z')


def _decimal(value, positive=False):
    if len(value)>40 or not re.fullmatch(r'[0-9]+(?:\.[0-9]+)?',value):raise ValueError('invalid numeric result')
    try:value=Decimal(value)
    except InvalidOperation:raise ValueError('invalid numeric result') from None
    if not value.is_finite() or value<0 or (positive and value<=0):raise ValueError('invalid numeric result')
    return value


def summarize(text):
    if len(text)>65536:raise ValueError('record too large')
    reader=csv.DictReader(io.StringIO(text))
    if tuple(reader.fieldnames or ())!=FIELDS:raise ValueError('unexpected CSV columns')
    seen=set();counts=Counter();negative=Counter();results=[]
    for row in reader:
        if set(row)!=set(FIELDS) or any(type(v) is not str for v in row.values()):raise ValueError('invalid CSV row')
        key=row['id'];status=row['status']
        if key not in EXPECTED or key in seen or status not in STATUSES:raise ValueError('invalid or duplicate scenario')
        seen.add(key);transport,direction,nominal,size=EXPECTED[key]
        if (row['requested_transport'],row['direction'],row['nominal_MiB'],row['exact_bytes'])!=(transport,direction,nominal,str(size)):raise ValueError(f'{key}: scenario differs from template')
        payload=FIELDS[6:]
        if status=='NOT_RUN':
            if any(row[k] for k in payload):raise ValueError(f'{key}: unrun scenario contains results')
        else:
            if row['actual_transport']!=transport and not (status in ('FAILED','UNCERTAIN') and row['actual_transport']=='UNKNOWN'):raise ValueError(f'{key}: actual transport does not match scenario')
            if not BUILD.fullmatch(row['build_SHA']) or not row['evidence'].strip():raise ValueError(f'{key}: missing exact build or evidence reference')
            if (status in ('PASS','CANCELLED') or row['source_SHA256']) and not HASH.fullmatch(row['source_SHA256']):raise ValueError(f'{key}: source digest missing or malformed')
            if row['existing_destination_preserved'] not in PRESERVED:raise ValueError(f'{key}: destination preservation unrecorded')
            for k in ('cancel_result','loss_result'):
                value=row[k] or 'NOT_RUN'
                if value not in NEGATIVE:raise ValueError(f'{key}: invalid negative observation')
                negative[value]+=1
            elapsed=_decimal(row['duration_seconds'],positive=True) if status in ('PASS','CANCELLED') or row['duration_seconds'] else None
            if status=='PASS':
                if not HASH.fullmatch(row['destination_SHA256']) or row['source_SHA256'].lower()!=row['destination_SHA256'].lower():raise ValueError(f'{key}: completed digest mismatch')
                if row['existing_destination_preserved'] not in ('YES','NOT_APPLICABLE'):raise ValueError(f'{key}: completed destination preservation unconfirmed')
                actual_mib=_decimal(row['avg_MiB_s']);actual_mbit=_decimal(row['avg_Mbit_s'])
                calc_mib=Decimal(size)/Decimal(1048576)/elapsed;calc_mbit=Decimal(size)*8/Decimal(1000000)/elapsed
                if abs(actual_mib-calc_mib)>Decimal('0.005') or abs(actual_mbit-calc_mbit)>Decimal('0.005'):raise ValueError(f'{key}: average rate differs from recorded bytes and time')
            elif any(row[k] for k in ('destination_SHA256','avg_MiB_s','avg_Mbit_s')):
                raise ValueError(f'{key}: incomplete outcome claims completed destination or speed')
        counts[status]+=1;results.append({'id':key,'status':status})
    if seen!=set(EXPECTED):raise ValueError('expected exactly 20 scenarios')
    return {'scope':'REPORTING_ONLY; validates supplied figures, not actual traffic, files or independent acceptance',
            'counts':{status:counts[status] for status in STATUSES},'negative_notes':{value:negative[value] for value in NEGATIVE},'scenarios':results}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('csv',nargs='?',type=Path,default=Path(__file__).resolve().parents[1]/'docs/EXPERT014_12_NETWORK_ACCEPTANCE.csv')
    args=parser.parse_args()
    try:
        with args.csv.open('r',encoding='utf-8',newline='') as file:text=file.read(65537)
        print(json.dumps(summarize(text),indent=2));return 0
    except (OSError,ValueError,csv.Error) as error:print(f'ERROR: {error}',file=sys.stderr);return 2


if __name__=='__main__':sys.exit(main())
