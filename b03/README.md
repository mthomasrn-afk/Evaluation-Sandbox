# DSG-01 B03 engineering candidate
Independently authored MIT, Python 3.12.10 standard library only. No model calls, network or dependency acquisition during construction. Evaluate only synthetic input on the authorized native runners. Not independently accepted or published for operational use.

Run `python -B b03/construct.py --spec b03/specs/A.json --out new-output` from the checkout with a fresh output path. For runtime, `python -B new-output/app.py --db fresh.sqlite` takes one JSON envelope on stdin. See CONTRACT.md for exact operations and refusal behavior. Generated app, common/storage components, canonical spec and plan, SQL schema and identities are standalone. Native engineering smoke witnesses via qualify.py. No reviewer materials or third product included.
