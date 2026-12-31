import sys
import time
import json
import random
import uuid
import argparse
import asyncio

# Add backend to path for imports
sys.path.insert(0, r'C:\Users\shari\cyber-threat-visualizer')
from backend.utils.redis_client import redis_manager


def generate_random_ip():
    return f"{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}.{random.randint(1, 255)}"


def generate_coordinates():
    # Random lat/lon
    return random.uniform(-90, 90), random.uniform(-180, 180)


async def main():
    parser = argparse.ArgumentParser(description="Mock DDoS Traffic Generator for Cyber Threat Visualizer UI")
    parser.add_argument("--redis", default="redis://localhost:6379/0", help="Redis URL")
    parser.add_argument("--rate", type=int, default=10, help="Events per second")
    parser.add_argument("--duration", type=int, default=30, help="Duration in seconds")
    parser.add_argument(
        "--type",
        choices=[
            "syn", "udp", "http", "icmp", "normal",
            "portscan", "connect", "xmas", "fin", "null",
            "bruteforce", "ssh", "ftp", "rdp", "mysql", "postgres", "redis", "mongodb",
        ],
        default="syn",
        help="Attack type",
    )

    args = parser.parse_args()

    print(f"Connecting to Redis at {args.redis}...")
    try:
        await redis_manager.connect()
        await redis_manager.ping()
        print("Connected to Redis successfully.")
    except Exception as e:
        print(f"Failed to connect to Redis: {e}")
        sys.exit(1)

    print(f"Starting {args.type.upper()} flood simulation for {args.duration} seconds at {args.rate} msgs/sec...")

    end_time = time.time() + args.duration
    target_ip = "192.168.1.100"
    target_lat, target_lon = 40.7128, -74.0060  # NYC

    msg_count = 0
    delay = 1.0 / args.rate

    port_scan_current = 1

    try:
        while time.time() < end_time:
            now = time.time()
            src_ip = generate_random_ip()
            src_lat, src_lon = generate_coordinates()

            dst_port = 443
            protocol = "TCP"
            threat_type = f"{args.type.upper()}_FLOOD"

            if args.type == "http":
                dst_port = 80
            elif args.type == "udp":
                protocol = "UDP"
            elif args.type == "icmp":
                protocol = "ICMP"
            elif args.type in ("portscan", "connect", "xmas", "fin", "null"):
                dst_port = port_scan_current
                port_scan_current = (port_scan_current % 65535) + 1
                threat_type = f"PORT_SCAN_{args.type.upper()}" if args.type != "portscan" else "PORT_SCAN"
            elif args.type in ("bruteforce", "ssh", "ftp", "rdp", "mysql", "postgres", "redis", "mongodb"):
                service_ports = {
                    "bruteforce": 22, "ssh": 22, "ftp": 21, "rdp": 3389,
                    "mysql": 3306, "postgres": 5432, "redis": 6379, "mongodb": 27017,
                }
                dst_port = service_ports[args.type]
                threat_type = f"BRUTE_FORCE_{args.type.upper()}" if args.type != "bruteforce" else "BRUTE_FORCE"
            elif args.type == "normal":
                dst_port = random.choice([80, 443, 53, 8080])
                threat_type = "NORMAL"

            # Generate Flow Feature
            flow = {
                "flow_id": str(uuid.uuid4()),
                "src_ip": src_ip,
                "dst_ip": target_ip,
                "src_port": random.randint(1024, 65535),
                "dst_port": dst_port,
                "protocol": protocol,
                "bytes_total": random.randint(40, 1500),
                "start_time": now,
                "length": random.randint(40, 1500),
                "source_mode": "SYNTHETIC",
                "is_baseline": args.type == "normal",
            }
            # Publish to pub/sub for real-time processing
            await redis_manager.publish_json("network:features", flow)
            # Add to stream for features endpoint
            await redis_manager.xadd("network:features", {"data": json.dumps(flow)}, maxlen=10000)

            # Generate Threat (skip for normal baseline traffic)
            if args.type != "normal" and random.random() > 0.3:  # 70% of traffic is flagged as anomalous
                threat = {
                    "anomaly": True,
                    "threat_type": threat_type,
                    "threat_score": random.uniform(0.7, 0.99),
                    "threat_level": "HIGH" if random.random() > 0.1 else "CRITICAL",
                    "src_ip": src_ip,
                    "dst_ip": target_ip,
                    "src_lat": src_lat,
                    "src_lon": src_lon,
                    "dst_lat": target_lat,
                    "dst_lon": target_lon,
                    "timestamp": now,
                    "features": flow,
                    "source_mode": "SYNTHETIC"
                }
                # Publish to pub/sub for real-time WebSocket clients
                await redis_manager.publish_json("network:threats", threat)
                # Add to stream for historical queries and stats
                await redis_manager.xadd("network:threats", {"data": json.dumps(threat)}, maxlen=10000)

            # Generate Stats update occasionally
            if msg_count % 10 == 0:
                stats = {
                    "packets_per_sec": args.rate,
                    "bytes_per_sec": args.rate * 500,
                    "active_flows": random.randint(100, 500),
                    "timestamp": now
                }
                await redis_manager.publish_json("network:stats", stats)
                # Also add to stream for stats endpoint
                await redis_manager.xadd("network:stats", {"data": json.dumps(stats)}, maxlen=10000)
                # Update system stats key
                system_stats = {
                    "packets_per_sec": args.rate,
                    "total_packets": msg_count,
                    "features_extracted": msg_count,
                    "active_flows": random.randint(100, 500),
                    "threats_detected": int(msg_count * 0.7),  # 70% flagged as threats
                    "anomaly_rate": 0.7
                }
                await redis_manager.set("system:stats", json.dumps(system_stats))

            msg_count += 1
            await asyncio.sleep(delay)

    except KeyboardInterrupt:
        print("\nSimulation stopped by user.")

    finally:
        await redis_manager.disconnect()

    print(f"\nSimulation complete. Sent {msg_count} events.")


if __name__ == "__main__":
    asyncio.run(main())