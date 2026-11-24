from pathlib import Path
import csv,json
root=Path(__file__).resolve().parents[1]/"data"/"synthetic"; root.mkdir(parents=True,exist_ok=True)
(root/"phishing_message.txt").write_text("SYNTHETIC: Verify your Example Bank account at https://example.test/verify or email support@example.test.\n",encoding="utf-8")
rows=[
{"timestamp":"2026-10-30 09:00:00","user":"user_a","event":"login","details":"synthetic login"},
{"timestamp":"2026-10-30 09:15:00","user":"user_a","event":"file_access","details":"synthetic file open"},
{"timestamp":"2026-10-30 09:30:00","user":"user_a","event":"bulk_file_access","details":"120 synthetic files"},
{"timestamp":"2026-10-30 09:45:00","user":"user_a","event":"usb_connected","details":"synthetic device event"}]
with (root/"insider_synthetic_log.csv").open("w",newline="",encoding="utf-8") as f:
 w=csv.DictWriter(f,fieldnames=rows[0]); w.writeheader(); w.writerows(rows)
(root/"cyberbullying_synthetic.json").write_text(json.dumps([{"message_id":"m1","sender":"user_x","recipient":"user_y","text":"You are not welcome here.","label":"synthetic_hostile"},{"message_id":"m2","sender":"user_x","recipient":"user_y","text":"I will keep bothering you.","label":"synthetic_hostile"}],indent=2),encoding="utf-8")
(root/"ransomware_like_synthetic.csv").write_text("timestamp,event,file_path\n2026-10-30 11:00:00,file_created,C:/lab/a.txt\n2026-10-30 11:01:00,file_renamed,C:/lab/a.txt.test\n2026-10-30 11:02:00,file_modified,C:/lab/b.txt\n",encoding="utf-8")
print("Synthetic samples created:",root)
