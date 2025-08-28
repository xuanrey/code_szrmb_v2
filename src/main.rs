mod network;
mod gg_2018;
mod mta;
use std::net::Ipv4Addr;
use gg_2018::test::{signv2,verifysigv2,load_key_data};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let local_id =0;
    let peer_id =1;
    let local_ip: Ipv4Addr = "192.168.71.25".parse().expect("Invalid IP address format");
    let peer_ip: Ipv4Addr = "192.168.71.31".parse().expect("Invalid IP address format");
    let local_port =8080;
    let peer_port=8081;
    let message ="test";
    let (r,s)=signv2(local_id,peer_id,&message,local_ip,peer_ip,local_port,peer_port).await?;

    // 另一台电脑
    // let local_id =1;
    // let peer_id =0;
    // let local_ip: Ipv4Addr = "192.168.71.31".parse().expect("Invalid IP address format");
    // let peer_ip: Ipv4Addr = "192.168.71.25".parse().expect("Invalid IP address format");
    // let local_port =8081;
    // let peer_port=8080;
    // let message ="test";
    // let (r,s)=signv2(local_id,peer_id,&message,local_ip,peer_ip,local_port,peer_port).await?;

    //验证举例
    let key_data = load_key_data()?;
    let mut y = key_data.y;
    let is_valid=verifysigv2(&r, &s, &message, &y);
    println!("Signature is: {}", is_valid);
    
    Ok(())
}



