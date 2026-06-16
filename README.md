pip install aiohttp tqdm

# مرحله ۱: کشیدن دامنه‌های جدید از Tranco + Majestic + Radar
python cf_sni_finder_v2.py --limit 100000 --concurrency 2000 --output sni_output

# مرحله ۲: merge با لیست اصلی + audit
python sni_merger.py --new-cf-file sni_output/cf_sni_list.txt --output sni_output
