#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let receipt = ucr05_net_tls_consumer::exercise_ring_free_tls_contract("net-tls-consumer")
        .map_err(std::io::Error::other)?;
    println!("{}", receipt.to_json());
    Ok(())
}
