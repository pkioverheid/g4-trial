import argparse
import logging
import sys
from pathlib import Path

from certbit.bin.generatecert import main as generate_cert
from certbit.bin.generatecrl import main as generate_crl
from certbit.domains import verify
from certbit.util import choose, load_yaml

logging.basicConfig(stream=sys.stdout, level=logging.INFO)
logger = logging.getLogger("create-ca")


def main():

    parser = argparse.ArgumentParser()
    parser.add_argument('--structure', default='structure.yaml', help="File containing the structure of hierarchies")
    args = parser.parse_args()

    options = load_yaml(args.structure)['domains']
    if not verify(options):
        sys.exit(1)

    hierarchy = choose("Choose a domain:", list(options.keys()))

    enrollmentfiles = options[hierarchy]
    generate_cert(enrollmentfiles)
        
    revocationfiles = [str(Path("revocations").joinpath(Path(enrollmentfile).name)) for enrollmentfile in enrollmentfiles]
    generate_crl(revocationfiles)

    print('\nTo automate this step, run next time:')

    gen_certs = ["generate-cert"]
    gen_certs.extend(enrollmentfiles)
    filenames = "\' \'".join(enrollmentfiles)
    print(f'generate-cert \'{filenames}\'')

    gen_crls = ["generate-crl"]
    gen_crls.extend(revocationfiles)
    filenames = "\' \'".join(revocationfiles)
    print(f'generate-crl --force \'{filenames}\'')


if __name__ == "__main__":
    main()
