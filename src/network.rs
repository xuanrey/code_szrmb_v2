use anyhow::{Context, Result};
use std::{
    net::{Ipv4Addr, SocketAddr},
    path::Path,
};
use tokio::{
    fs::File,
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
    time::{timeout, Duration},
};

pub async fn exchange_files_phase1(
    // role: u8,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_port: u16,
    peer_port: u16,
) -> Result<()> {
    // // 确定端口配置
    // let (local_port, peer_port) = if role == 0 {
    //     (8080, 8081) // 电脑0监听8080，连接电脑1的8081
    // } else {
    //     (8081, 8080) // 电脑1监听8081，连接电脑0的8080
    // };
    
    // println!("Starting as Computer {}...", role);
    println!("Local: {}:{}", local_ip, local_port);
    println!("Peer: {}:{}", peer_ip, peer_port);
    
    // 确保共享目录存在
    tokio::fs::create_dir_all("share").await?;
    
    // 检查本地文件是否存在
    let local_file_path = "share/phase1_local.json";
    if !Path::new(local_file_path).exists() {
        anyhow::bail!("Local file {} does not exist", local_file_path);
    }
    println!("Local file found: {}", local_file_path);
    
    // 绑定监听端口
    let listener = TcpListener::bind(SocketAddr::new(local_ip.into(), local_port)).await
        .context(format!("Failed to bind to {}:{}", local_ip, local_port))?;
    println!("Successfully bound to {}:{}", local_ip, local_port);
    
    // 同时执行发送和接收任务
    let send_task = send_file(peer_ip, peer_port, local_file_path);
    let receive_task = receive_file_phase1(listener);
    
    // 等待两个任务完成
    let (send_result, receive_result) = tokio::join!(send_task, receive_task);
    
    send_result.context("Failed to send file")?;
    receive_result.context("Failed to receive file")?;
    
    println!("File exchange completed successfully!");
    Ok(())
}

/// 接收对方发送的文件
async fn receive_file_phase1(listener: TcpListener) -> Result<()> {
    let file_path = "share/phase1_peer.json";
    
    println!("Waiting for incoming connection...");
    
    // 设置超时时间
    let (mut stream, addr) = timeout(Duration::from_secs(30), listener.accept()).await?
        .context("Timeout waiting for connection")?;
    
    println!("Accepted connection from {}", addr);
    
    // 接收文件大小
    let mut size_buf = [0; 8];
    stream.read_exact(&mut size_buf).await?;
    let file_size = u64::from_be_bytes(size_buf);
    
    println!("Receiving file ({} bytes)...", file_size);
    
    // 接收文件内容
    let mut contents = vec![0; file_size as usize];
    stream.read_exact(&mut contents).await?;
    
    // 保存文件
    let mut file = File::create(file_path).await?;
    file.write_all(&contents).await?;
    
    println!("File received and saved as {}", file_path);
    Ok(())
}


// 阶段2

pub async fn exchange_files_phase2(
    // role: u8,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_port: u16,
    peer_port: u16,
) -> Result<()> {
    // // 确定端口配置
    // let (local_port, peer_port) = if role == 0 {
    //     (8080, 8081) // 电脑0监听8080，连接电脑1的8081
    // } else {
    //     (8081, 8080) // 电脑1监听8081，连接电脑0的8080
    // };
    
    // println!("Starting as Computer {}...", role);
    println!("Local: {}:{}", local_ip, local_port);
    println!("Peer: {}:{}", peer_ip, peer_port);
    
    // 确保共享目录存在
    tokio::fs::create_dir_all("share").await?;
    
    // 检查本地文件是否存在
    let local_file_path = "share/phase2_local.json";
    if !Path::new(local_file_path).exists() {
        anyhow::bail!("Local file {} does not exist", local_file_path);
    }
    println!("Local file found: {}", local_file_path);
    
    // 绑定监听端口
    let listener = TcpListener::bind(SocketAddr::new(local_ip.into(), local_port)).await
        .context(format!("Failed to bind to {}:{}", local_ip, local_port))?;
    println!("Successfully bound to {}:{}", local_ip, local_port);
    
    // 同时执行发送和接收任务
    let send_task = send_file(peer_ip, peer_port, local_file_path);
    let receive_task = receive_file_phase2(listener);
    
    // 等待两个任务完成
    let (send_result, receive_result) = tokio::join!(send_task, receive_task);
    
    send_result.context("Failed to send file")?;
    receive_result.context("Failed to receive file")?;
    
    println!("File exchange completed successfully!");
    Ok(())
}

/// 接收对方发送的文件
async fn receive_file_phase2(listener: TcpListener) -> Result<()> {
    let file_path = "share/phase2_peer.json";
    
    println!("Waiting for incoming connection...");
    
    // 设置超时时间
    let (mut stream, addr) = timeout(Duration::from_secs(30), listener.accept()).await?
        .context("Timeout waiting for connection")?;
    
    println!("Accepted connection from {}", addr);
    
    // 接收文件大小
    let mut size_buf = [0; 8];
    stream.read_exact(&mut size_buf).await?;
    let file_size = u64::from_be_bytes(size_buf);
    
    println!("Receiving file ({} bytes)...", file_size);
    
    // 接收文件内容
    let mut contents = vec![0; file_size as usize];
    stream.read_exact(&mut contents).await?;
    
    // 保存文件
    let mut file = File::create(file_path).await?;
    file.write_all(&contents).await?;
    
    println!("File received and saved as {}", file_path);
    Ok(())
}


// 阶段3

pub async fn exchange_files_phase3(
    // role: u8,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_port: u16,
    peer_port: u16,
) -> Result<()> {
    // // 确定端口配置
    // let (local_port, peer_port) = if role == 0 {
    //     (8080, 8081) // 电脑0监听8080，连接电脑1的8081
    // } else {
    //     (8081, 8080) // 电脑1监听8081，连接电脑0的8080
    // };
    
    // println!("Starting as Computer {}...", role);
    println!("Local: {}:{}", local_ip, local_port);
    println!("Peer: {}:{}", peer_ip, peer_port);
    
    // 确保共享目录存在
    tokio::fs::create_dir_all("share").await?;
    
    // 检查本地文件是否存在
    let local_file_path = "share/phase3_local.json";
    if !Path::new(local_file_path).exists() {
        anyhow::bail!("Local file {} does not exist", local_file_path);
    }
    println!("Local file found: {}", local_file_path);
    
    // 绑定监听端口
    let listener = TcpListener::bind(SocketAddr::new(local_ip.into(), local_port)).await
        .context(format!("Failed to bind to {}:{}", local_ip, local_port))?;
    println!("Successfully bound to {}:{}", local_ip, local_port);
    
    // 同时执行发送和接收任务
    let send_task = send_file(peer_ip, peer_port, local_file_path);
    let receive_task = receive_file_phase3(listener);
    
    // 等待两个任务完成
    let (send_result, receive_result) = tokio::join!(send_task, receive_task);
    
    send_result.context("Failed to send file")?;
    receive_result.context("Failed to receive file")?;
    
    println!("File exchange completed successfully!");
    Ok(())
}

/// 接收对方发送的文件
async fn receive_file_phase3(listener: TcpListener) -> Result<()> {
    let file_path = "share/phase3_peer.json";
    
    println!("Waiting for incoming connection...");
    
    // 设置超时时间
    let (mut stream, addr) = timeout(Duration::from_secs(30), listener.accept()).await?
        .context("Timeout waiting for connection")?;
    
    println!("Accepted connection from {}", addr);
    
    // 接收文件大小
    let mut size_buf = [0; 8];
    stream.read_exact(&mut size_buf).await?;
    let file_size = u64::from_be_bytes(size_buf);
    
    println!("Receiving file ({} bytes)...", file_size);
    
    // 接收文件内容
    let mut contents = vec![0; file_size as usize];
    stream.read_exact(&mut contents).await?;
    
    // 保存文件
    let mut file = File::create(file_path).await?;
    file.write_all(&contents).await?;
    
    println!("File received and saved as {}", file_path);
    Ok(())
}

//阶段4

pub async fn exchange_files_phase4(
    // role: u8,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_port: u16,
    peer_port: u16,
) -> Result<()> {
    // // 确定端口配置
    // let (local_port, peer_port) = if role == 0 {
    //     (8080, 8081) // 电脑0监听8080，连接电脑1的8081
    // } else {
    //     (8081, 8080) // 电脑1监听8081，连接电脑0的8080
    // };
    
    // println!("Starting as Computer {}...", role);
    println!("Local: {}:{}", local_ip, local_port);
    println!("Peer: {}:{}", peer_ip, peer_port);
    
    // 确保共享目录存在
    tokio::fs::create_dir_all("share").await?;
    
    // 检查本地文件是否存在
    let local_file_path = "share/phase4_local.json";
    if !Path::new(local_file_path).exists() {
        anyhow::bail!("Local file {} does not exist", local_file_path);
    }
    println!("Local file found: {}", local_file_path);
    
    // 绑定监听端口
    let listener = TcpListener::bind(SocketAddr::new(local_ip.into(), local_port)).await
        .context(format!("Failed to bind to {}:{}", local_ip, local_port))?;
    println!("Successfully bound to {}:{}", local_ip, local_port);
    
    // 同时执行发送和接收任务
    let send_task = send_file(peer_ip, peer_port, local_file_path);
    let receive_task = receive_file_phase4(listener);
    
    // 等待两个任务完成
    let (send_result, receive_result) = tokio::join!(send_task, receive_task);
    
    send_result.context("Failed to send file")?;
    receive_result.context("Failed to receive file")?;
    
    println!("File exchange completed successfully!");
    Ok(())
}

/// 接收对方发送的文件
async fn receive_file_phase4(listener: TcpListener) -> Result<()> {
    let file_path = "share/phase4_peer.json";
    
    println!("Waiting for incoming connection...");
    
    // 设置超时时间
    let (mut stream, addr) = timeout(Duration::from_secs(30), listener.accept()).await?
        .context("Timeout waiting for connection")?;
    
    println!("Accepted connection from {}", addr);
    
    // 接收文件大小
    let mut size_buf = [0; 8];
    stream.read_exact(&mut size_buf).await?;
    let file_size = u64::from_be_bytes(size_buf);
    
    println!("Receiving file ({} bytes)...", file_size);
    
    // 接收文件内容
    let mut contents = vec![0; file_size as usize];
    stream.read_exact(&mut contents).await?;
    
    // 保存文件
    let mut file = File::create(file_path).await?;
    file.write_all(&contents).await?;
    
    println!("File received and saved as {}", file_path);
    Ok(())
}

//阶段5

pub async fn exchange_files_phase5(
    // role: u8,
    local_ip: Ipv4Addr,
    peer_ip: Ipv4Addr,
    local_port: u16,
    peer_port: u16,
) -> Result<()> {
    // // 确定端口配置
    // let (local_port, peer_port) = if role == 0 {
    //     (8080, 8081) // 电脑0监听8080，连接电脑1的8081
    // } else {
    //     (8081, 8080) // 电脑1监听8081，连接电脑0的8080
    // };
    
    // println!("Starting as Computer {}...", role);
    println!("Local: {}:{}", local_ip, local_port);
    println!("Peer: {}:{}", peer_ip, peer_port);
    
    // 确保共享目录存在
    tokio::fs::create_dir_all("share").await?;
    
    // 检查本地文件是否存在
    let local_file_path = "share/phase5_local.json";
    if !Path::new(local_file_path).exists() {
        anyhow::bail!("Local file {} does not exist", local_file_path);
    }
    println!("Local file found: {}", local_file_path);
    
    // 绑定监听端口
    let listener = TcpListener::bind(SocketAddr::new(local_ip.into(), local_port)).await
        .context(format!("Failed to bind to {}:{}", local_ip, local_port))?;
    println!("Successfully bound to {}:{}", local_ip, local_port);
    
    // 同时执行发送和接收任务
    let send_task = send_file(peer_ip, peer_port, local_file_path);
    let receive_task = receive_file_phase5(listener);
    
    // 等待两个任务完成
    let (send_result, receive_result) = tokio::join!(send_task, receive_task);
    
    send_result.context("Failed to send file")?;
    receive_result.context("Failed to receive file")?;
    
    println!("File exchange completed successfully!");
    Ok(())
}

/// 接收对方发送的文件
async fn receive_file_phase5(listener: TcpListener) -> Result<()> {
    let file_path = "share/phase5_peer.json";
    
    println!("Waiting for incoming connection...");
    
    // 设置超时时间
    let (mut stream, addr) = timeout(Duration::from_secs(30), listener.accept()).await?
        .context("Timeout waiting for connection")?;
    
    println!("Accepted connection from {}", addr);
    
    // 接收文件大小
    let mut size_buf = [0; 8];
    stream.read_exact(&mut size_buf).await?;
    let file_size = u64::from_be_bytes(size_buf);
    
    println!("Receiving file ({} bytes)...", file_size);
    
    // 接收文件内容
    let mut contents = vec![0; file_size as usize];
    stream.read_exact(&mut contents).await?;
    
    // 保存文件
    let mut file = File::create(file_path).await?;
    file.write_all(&contents).await?;
    
    println!("File received and saved as {}", file_path);
    Ok(())
}


/// 发送文件到对方
async fn send_file(peer_ip: Ipv4Addr, peer_port: u16, file_path: &str) -> Result<()> {
    println!("Attempting to connect to {}:{}...", peer_ip, peer_port);
    
    // 连接到对方，最多重试5次
    let mut retries = 0;
    let max_retries = 5;
    let mut stream = loop {
        match TcpStream::connect(SocketAddr::new(peer_ip.into(), peer_port)).await {
            Ok(stream) => break stream,
            Err(e) if retries < max_retries => {
                retries += 1;
                println!("Connection attempt {} failed: {}. Retrying in 1s...", retries, e);
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e).context("Failed to connect after multiple attempts"),
        }
    };
    
    println!("Connected to peer, sending file...");
    
    // 读取文件内容
    let mut file = File::open(file_path).await?;
    let mut contents = Vec::new();
    file.read_to_end(&mut contents).await?;
    
    // 发送文件大小
    let file_size = contents.len() as u64;
    stream.write_all(&file_size.to_be_bytes()).await?;
    
    // 发送文件内容
    stream.write_all(&contents).await?;
    stream.flush().await?;
    
    println!("File sent successfully ({} bytes)", file_size);
    Ok(())
}



// /// 获取本机IP地址
// pub fn get_local_ip() -> Result<Option<Ipv4Addr>> {
//     let socket = std::net::UdpSocket::bind("0.0.0.0:0")?;
//     socket.connect("8.8.8.8:80")?;
    
//     if let std::net::SocketAddr::V4(addr) = socket.local_addr()? {
//         return Ok(Some(*addr.ip()));
//     }
    
//     Ok(None)
// }