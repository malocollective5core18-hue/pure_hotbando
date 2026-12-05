package HotBandoAccounting;

use strict;
use warnings;
use Exporter 'import';

our @EXPORT_OK = qw(calculate_usage_delta split_allowance_delta);

# MikroTik sends cumulative octet counters. Retransmitted or out-of-order
# packets must never turn into a negative delta.
sub calculate_usage_delta {
    my ($previous_input, $previous_output, $input, $output) = @_;
    $previous_input ||= 0;
    $previous_output ||= 0;
    $input ||= 0;
    $output ||= 0;

    my $input_delta = $input > $previous_input ? $input - $previous_input : 0;
    my $output_delta = $output > $previous_output ? $output - $previous_output : 0;
    return $input_delta + $output_delta;
}

# An expired paid package may retain bytes, but those bytes are not authorized
# by post_auth. In that state only free/ad bytes may be consumed. An active
# uncapped paid package does not debit either byte bucket.
sub split_allowance_delta {
    my ($user, $delta) = @_;
    return (0, 0) unless $user && $delta > 0;

    my $paid_active = $user->{paid_active} ? 1 : 0;
    my $paid_limit = int($user->{paid_data_limit_bytes} || 0);
    my $paid_remaining = int($user->{paid_bytes_remaining} || 0);
    my $free_remaining = int($user->{free_bytes} || 0);
    $paid_remaining = 0 if $paid_remaining < 0;
    $free_remaining = 0 if $free_remaining < 0;

    return (0, 0) if $paid_active && $paid_limit == 0;

    my $from_paid = 0;
    if ($paid_active && $paid_limit > 0) {
        $from_paid = $delta < $paid_remaining ? $delta : $paid_remaining;
    }

    my $after_paid = $delta - $from_paid;
    my $from_free = $after_paid < $free_remaining ? $after_paid : $free_remaining;
    return ($from_paid, $from_free);
}

1;
