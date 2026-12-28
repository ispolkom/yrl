"""Synthetic records only. No network activity or live test runner."""
import csv
import io
import unittest
from check_network_acceptance_records import EXPECTED, FIELDS, summarize


def records():
    out=[]
    for key,(transport,direction,nominal,size) in EXPECTED.items():
        entry=dict.fromkeys(FIELDS,'');entry.update(id=key,requested_transport=transport,direction=direction,nominal_MiB=nominal,exact_bytes=str(size),status='NOT_RUN');out.append(entry)
    return out


def encode(rows):
    text=io.StringIO();writer=csv.DictWriter(text,fieldnames=FIELDS);writer.writeheader();writer.writerows(rows);return text.getvalue()


def pass_record(row):
    row.update(status='PASS',actual_transport=row['requested_transport'],duration_seconds='2',avg_MiB_s='0.50',avg_Mbit_s='4.19',source_SHA256='a'*64,destination_SHA256='a'*64,existing_destination_preserved='YES',cancel_result='NOT_RUN',loss_result='NOT_RUN',build_SHA='b'*40,evidence='synthetic local reference')


class RecordTests(unittest.TestCase):
    def test_blank_matrix_is_not_acceptance(self):
        result=summarize(encode(records()));self.assertEqual(result['counts']['NOT_RUN'],20);self.assertEqual(result['counts']['PASS'],0)
        self.assertIn('REPORTING_ONLY',result['scope'])
    def test_pass_reconciles_supplied_arithmetic_and_hashes(self):
        rows=records();pass_record(rows[0]);result=summarize(encode(rows));self.assertEqual(result['counts']['PASS'],1);self.assertEqual(result['negative_notes']['NOT_RUN'],2)
    def test_mismatching_transport_rejected(self):
        rows=records();pass_record(rows[0]);rows[0]['actual_transport']='USB'
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_uncertain_attempt_does_not_invent_route_or_duration(self):
        rows=records();rows[0].update(status='UNCERTAIN',actual_transport='UNKNOWN',existing_destination_preserved='UNKNOWN',build_SHA='b'*40,evidence='synthetic connection state unknown')
        self.assertEqual(summarize(encode(rows))['counts']['UNCERTAIN'],1)
        rows[0]['status']='PASS'
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_wrong_digest_rejected(self):
        rows=records();pass_record(rows[0]);rows[0]['destination_SHA256']='c'*64
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_wrong_speed_rejected(self):
        rows=records();pass_record(rows[0]);rows[0]['avg_Mbit_s']='99.0'
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_missing_evidence_rejected(self):
        rows=records();pass_record(rows[0]);rows[0]['evidence']=''
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_not_run_cannot_contain_result(self):
        rows=records();rows[0]['source_SHA256']='a'*64
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_cancelled_cannot_claim_saved_destination(self):
        rows=records();r=rows[0];r.update(status='CANCELLED',actual_transport='Wi-Fi',duration_seconds='1',source_SHA256='a'*64,existing_destination_preserved='YES',cancel_result='PRESERVED',build_SHA='b'*40,evidence='synthetic cancellation')
        result=summarize(encode(rows));self.assertEqual(result['counts']['CANCELLED'],1);r['destination_SHA256']='a'*64
        with self.assertRaises(ValueError):summarize(encode(rows))
    def test_wrong_size_duplicate_missing_rejected(self):
        rows=records();rows[0]['exact_bytes']='1000000'
        with self.assertRaises(ValueError):summarize(encode(rows))
        with self.assertRaises(ValueError):summarize(encode(records()[:-1]))
        with self.assertRaises(ValueError):summarize(encode(records()+records()[:1]))
    def test_nonfinite_and_nonpositive_duration_rejected(self):
        for value in ('NaN','Infinity','0','-1'):
            rows=records();pass_record(rows[0]);rows[0]['duration_seconds']=value
            with self.subTest(value=value),self.assertRaises(ValueError):summarize(encode(rows))
    def test_cancel_loss_not_implied_by_success(self):
        rows=records();pass_record(rows[0]);rows[0]['cancel_result']='PRESERVED';rows[0]['loss_result']='UNCERTAIN';result=summarize(encode(rows));self.assertEqual(result['negative_notes']['PRESERVED'],1);self.assertEqual(result['negative_notes']['UNCERTAIN'],1)


if __name__=='__main__':unittest.main()
