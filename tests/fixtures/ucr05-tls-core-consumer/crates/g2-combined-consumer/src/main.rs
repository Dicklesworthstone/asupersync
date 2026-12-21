#![forbid(unsafe_code)]

fn main() -> Result<(), Box<dyn std::error::Error>> {
    ucr05_atp_cli_consumer::assert_ring_free_before_default_provider()
        .map_err(std::io::Error::other)?;
    let receipt = ucr05_net_tls_consumer::exercise_ring_free_tls_contract("g2-combined-consumer")
        .map_err(std::io::Error::other)?;
    println!("{}", receipt.to_json());
    Ok(())
}
