const path = require('path');
const { execFileSync } = require('child_process');

const authPath = path.join(__dirname, '..', 'freeradius', 'perl', 'hotbando_auth.pl');
const perlDir = path.dirname(authPath);

function perlResult(body) {
    const harness = `
        use strict;
        no strict 'vars';
        use JSON::PP qw(encode_json);
        do $ARGV[0] or die $@ || $!;
        no warnings 'redefine';
        ${body}
    `;
    return JSON.parse(execFileSync('perl', ['-I', perlDir, '-MJSON::PP', '-e', harness, authPath], { encoding: 'utf8' }));
}

function postAuth(allowanceExpression) {
    return perlResult(`
        *main::_load_allowance = sub { return ${allowanceExpression}; };
        $RAD_REQUEST{'User-Name'} = '255700000001';
        my $status = main::post_auth();
        print encode_json({ status => $status, reply => \\%RAD_REPLY });
    `);
}

describe('FreeRADIUS post-auth entitlement revalidation', () => {
    test('database unavailable after authorize rejects instead of accepting without limits', () => {
        const result = perlResult(`
            *main::_db_connect = sub { return undef; };
            $RAD_REQUEST{'User-Name'} = '255700000001';
            my $authorize = main::authorize();
            my $post_auth = main::post_auth();
            print encode_json({ authorize => $authorize, post_auth => $post_auth });
        `);
        expect(result).toEqual({ authorize: 6, post_auth: 0 });
    });

    test('authorization query exceptions reject instead of escaping module handling', () => {
        const result = perlResult(`
            *main::_find_entitled_user = sub { die "authorize query failed"; };
            $RAD_REQUEST{'User-Name'} = '255700000001';
            my $status = main::authorize();
            print encode_json({ status => $status });
        `);
        expect(result).toEqual({ status: 0 });
    });

    test('allowance lookup exception rejects', () => {
        expect(postAuth('die "db query failed"')).toMatchObject({ status: 0, reply: {} });
    });

    test.each([
        ['no user row', 'undef'],
        ['zero balances', '[0, 0, 0, 0, 0]'],
        ['expired paid entitlement without free bytes', '[0, 800, 1000, 0, 0]']
    ])('rejects %s', (_label, allowance) => {
        expect(postAuth(allowance)).toMatchObject({ status: 0, reply: {} });
    });

    test('active capped paid entitlement returns time and remaining byte limits', () => {
        const result = postAuth('[0, 80, 1000, 1200, 1]');
        expect(result.status).toBe(2);
        expect(result.reply).toMatchObject({ 'Session-Timeout': 1200, 'Mikrotik-Total-Limit': 80 });
    });

    test('active unlimited paid entitlement remains valid without byte cap', () => {
        const result = postAuth('[0, 0, 0, 3600, 1]');
        expect(result.status).toBe(2);
        expect(result.reply).toEqual({ 'Session-Timeout': 3600 });
    });

    test('free/ad allowance works when paid entitlement is inactive', () => {
        const result = postAuth('[500, 800, 1000, 0, 0]');
        expect(result.status).toBe(2);
        expect(result.reply).toEqual({ 'Mikrotik-Total-Limit': 500 });
    });

    test('expired paid bytes are not returned as paid quota but active free bytes remain valid', () => {
        const result = postAuth('[250, 800, 1000, 0, 0]');
        expect(result.status).toBe(2);
        expect(result.reply).toEqual({ 'Mikrotik-Total-Limit': 250 });
    });
});
