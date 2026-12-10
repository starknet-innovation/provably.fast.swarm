use pqbench_ml_dsa_44::cache;

// The account's path: tr and A-hat precomputed from the key, then the signature checked from them.
fn cached_verify(m: felt252, pk: Span<felt252>, sig: Span<felt252>) -> bool {
    match cache::precompute(pk) {
        Some((tr, a)) => cache::verify_cached(m, pk, sig, tr.span(), a.span()),
        None => false,
    }
}
