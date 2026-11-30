use subtle::{Choice, ConstantTimeEq};

pub(crate) fn header_values<'a>(
    headers: &[(&'a str, &'a str)],
    name: &str,
) -> impl Iterator<Item = &'a str> {
    headers
        .iter()
        .filter(move |(header, _)| header.eq_ignore_ascii_case(name))
        .map(|&(_, value)| value)
}

pub(crate) fn constant_time_eq_unique(
    mut values: impl Iterator<Item: AsRef<str>>,
    expected: &str,
) -> Choice {
    match (values.next(), values.next()) {
        (Some(value), None) => value.as_ref().as_bytes().ct_eq(expected.as_bytes()),
        _ => Choice::from(0),
    }
}
