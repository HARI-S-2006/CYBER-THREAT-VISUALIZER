"""Feature extraction from raw network packets."""
import time
import statistics
import math
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Optional
from collections import Counter

from scapy.layers.inet import IP, TCP, UDP, ICMP
from scapy.layers.l2 import Ether
from scapy.packet import Packet

from backend.config import settings
from backend.sniffer.geoip_cache import get_location, GeoLocation


@dataclass
class FlowKey:
    """Unique identifier for a network flow."""
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    
    def __hash__(self):
        return hash((self.src_ip, self.dst_ip, self.src_port, self.dst_port, self.protocol))
    
    def __eq__(self, other):
        if not isinstance(other, FlowKey):
            return False
        return (self.src_ip == other.src_ip and 
                self.dst_ip == other.dst_ip and
                self.src_port == other.src_port and
                self.dst_port == other.dst_port and
                self.protocol == other.protocol)
    
    def reverse(self) -> 'FlowKey':
        """Return the reverse flow key."""
        return FlowKey(
            src_ip=self.dst_ip,
            dst_ip=self.src_ip,
            src_port=self.dst_port,
            dst_port=self.src_port,
            protocol=self.protocol
        )


@dataclass
class PacketInfo:
    """Information extracted from a single packet."""
    timestamp: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: str
    length: int
    tcp_flags: str = ""
    ttl: int = 0
    payload: bytes = b""


@dataclass
class FlowFeatures:
    """Aggregated features for a network flow."""
    # Flow identification
    flow_key: FlowKey
    start_time: float
    last_time: float
    
    # Packet counts
    packet_count: int = 0
    byte_count: int = 0
    fwd_packets: int = 0
    fwd_bytes: int = 0
    bwd_packets: int = 0
    bwd_bytes: int = 0
    
    # Timing (overall)
    inter_arrival_times: list[float] = field(default_factory=list)
    last_packet_time: float = 0
    
    # Timing per direction
    fwd_inter_arrival_times: list[float] = field(default_factory=list)
    bwd_inter_arrival_times: list[float] = field(default_factory=list)
    fwd_last_packet_time: float = 0
    bwd_last_packet_time: float = 0
    
    # Packet sizes
    packet_sizes: list[int] = field(default_factory=list)
    fwd_packet_sizes: list[int] = field(default_factory=list)
    bwd_packet_sizes: list[int] = field(default_factory=list)
    
    # Payload for entropy calculation
    fwd_payloads: list[bytes] = field(default_factory=list)
    bwd_payloads: list[bytes] = field(default_factory=list)
    
    # TCP flags per direction
    fwd_tcp_flags: Counter = field(default_factory=Counter)
    bwd_tcp_flags: Counter = field(default_factory=Counter)
    
    # Protocol
    protocols: Counter = field(default_factory=Counter)
    
    # Direction (for determining forward/backward)
    first_packet_direction: Optional[str] = None
    
    # GeoIP
    src_geo: Optional[object] = None
    dst_geo: Optional[object] = None
    
    def add_packet(self, pkt_info: PacketInfo, is_forward: bool) -> None:
        """Add a packet to this flow."""
        now = pkt_info.timestamp
        
        # Overall timing
        if self.last_packet_time > 0:
            self.inter_arrival_times.append(now - self.last_packet_time)
        self.last_packet_time = now
        
        # Counts
        self.packet_count += 1
        self.byte_count += pkt_info.length
        self.packet_sizes.append(pkt_info.length)
        self.protocols[pkt_info.protocol] += 1
        
        if is_forward:
            self.fwd_packets += 1
            self.fwd_bytes += pkt_info.length
            self.fwd_packet_sizes.append(pkt_info.length)
            if pkt_info.payload:
                self.fwd_payloads.append(pkt_info.payload)
            
            # Forward timing
            if self.fwd_last_packet_time > 0:
                self.fwd_inter_arrival_times.append(now - self.fwd_last_packet_time)
            self.fwd_last_packet_time = now
            
            # Forward TCP flags
            if pkt_info.tcp_flags:
                self.fwd_tcp_flags[pkt_info.tcp_flags] += 1
        else:
            self.bwd_packets += 1
            self.bwd_bytes += pkt_info.length
            self.bwd_packet_sizes.append(pkt_info.length)
            if pkt_info.payload:
                self.bwd_payloads.append(pkt_info.payload)
            
            # Backward timing
            if self.bwd_last_packet_time > 0:
                self.bwd_inter_arrival_times.append(now - self.bwd_last_packet_time)
            self.bwd_last_packet_time = now
            
            # Backward TCP flags
            if pkt_info.tcp_flags:
                self.bwd_tcp_flags[pkt_info.tcp_flags] += 1
        
        self.last_time = now
    
    @staticmethod
    def _calculate_entropy(data: bytes) -> float:
        """Calculate Shannon entropy of byte data."""
        if not data:
            return 0.0
        freq = Counter(data)
        entropy = 0.0
        data_len = len(data)
        for count in freq.values():
            p = count / data_len
            entropy -= p * math.log2(p)
        return entropy
    
    @staticmethod
    def _get_protocol_encoded(protocol: str) -> int:
        """Encode protocol to numeric value."""
        return {"TCP": 6, "UDP": 17, "ICMP": 1}.get(protocol, 0)
    
    @staticmethod
    def _get_port_category(port: int) -> int:
        """Categorize port: 0=well-known(<1024), 1=registered(1024-49151), 2=dynamic(>49151)."""
        if port < 1024:
            return 0
        elif port < 49152:
            return 1
        else:
            return 2
    
    def _compute_tcp_flag_features(self, flags_counter: Counter) -> dict:
        """Compute TCP flag ratios from a counter."""
        total = sum(flags_counter.values())
        if total == 0:
            return {
                "syn": 0, "ack": 0, "fin": 0, "rst": 0, "psh": 0
            }
        return {
            "syn": flags_counter.get('S', 0) / total,
            "ack": flags_counter.get('A', 0) / total,
            "fin": flags_counter.get('F', 0) / total,
            "rst": flags_counter.get('R', 0) / total,
            "psh": flags_counter.get('P', 0) / total,
        }
    
    def _compute_payload_entropy(self, payloads: list[bytes]) -> float:
        """Compute average payload entropy."""
        if not payloads:
            return 0.0
        entropies = [self._calculate_entropy(p) for p in payloads if p]
        return statistics.mean(entropies) if entropies else 0.0
    
    def compute_features(self) -> dict:
        """Compute ML-ready features from aggregated data."""
        duration = self.last_time - self.start_time if self.last_time > self.start_time else 0.001
        duration_ms = duration * 1000
        
        # Basic rates
        packet_rate = self.packet_count / duration
        byte_rate = self.byte_count / duration
        
        # Overall packet size stats
        if self.packet_sizes:
            avg_pkt_size = statistics.mean(self.packet_sizes)
            std_pkt_size = statistics.stdev(self.packet_sizes) if len(self.packet_sizes) > 1 else 0
            min_pkt_size = min(self.packet_sizes)
            max_pkt_size = max(self.packet_sizes)
        else:
            avg_pkt_size = std_pkt_size = min_pkt_size = max_pkt_size = 0
        
        # Overall inter-arrival stats
        if self.inter_arrival_times:
            avg_iat = statistics.mean(self.inter_arrival_times)
            std_iat = statistics.stdev(self.inter_arrival_times) if len(self.inter_arrival_times) > 1 else 0
            min_iat = min(self.inter_arrival_times)
            max_iat = max(self.inter_arrival_times)
        else:
            avg_iat = std_iat = min_iat = max_iat = 0
        
        # Forward IAT stats
        if self.fwd_inter_arrival_times:
            iat_fwd_mean = statistics.mean(self.fwd_inter_arrival_times) * 1000  # ms
            iat_fwd_std = statistics.stdev(self.fwd_inter_arrival_times) * 1000 if len(self.fwd_inter_arrival_times) > 1 else 0
        else:
            iat_fwd_mean = iat_fwd_std = 0
        
        # Backward IAT stats
        if self.bwd_inter_arrival_times:
            iat_bwd_mean = statistics.mean(self.bwd_inter_arrival_times) * 1000  # ms
            iat_bwd_std = statistics.stdev(self.bwd_inter_arrival_times) * 1000 if len(self.bwd_inter_arrival_times) > 1 else 0
        else:
            iat_bwd_mean = iat_bwd_std = 0
        
        # Forward packet size stats
        if self.fwd_packet_sizes:
            pkt_len_fwd_mean = statistics.mean(self.fwd_packet_sizes)
            pkt_len_fwd_std = statistics.stdev(self.fwd_packet_sizes) if len(self.fwd_packet_sizes) > 1 else 0
        else:
            pkt_len_fwd_mean = pkt_len_fwd_std = 0
        
        # Backward packet size stats
        if self.bwd_packet_sizes:
            pkt_len_bwd_mean = statistics.mean(self.bwd_packet_sizes)
            pkt_len_bwd_std = statistics.stdev(self.bwd_packet_sizes) if len(self.bwd_packet_sizes) > 1 else 0
        else:
            pkt_len_bwd_mean = pkt_len_bwd_std = 0
        
        # TCP flag features per direction
        fwd_tcp = self._compute_tcp_flag_features(self.fwd_tcp_flags)
        bwd_tcp = self._compute_tcp_flag_features(self.bwd_tcp_flags)
        
        # Payload entropy per direction
        payload_entropy_fwd_mean = self._compute_payload_entropy(self.fwd_payloads)
        payload_entropy_bwd_mean = self._compute_payload_entropy(self.bwd_payloads)
        
        # Protocol encoding
        protocol_encoded = self._get_protocol_encoded(self.flow_key.protocol)
        
        # Port categories
        src_port_category = self._get_port_category(self.flow_key.src_port)
        dst_port_category = self._get_port_category(self.flow_key.dst_port)
        
        # Direction ratios
        fwd_pkt_ratio = self.fwd_packets / self.packet_count if self.packet_count > 0 else 0
        fwd_byte_ratio = self.fwd_bytes / self.byte_count if self.byte_count > 0 else 0
        
        return {
            # Flow identification
            "src_ip": self.flow_key.src_ip,
            "dst_ip": self.flow_key.dst_ip,
            "src_port": self.flow_key.src_port,
            "dst_port": self.flow_key.dst_port,
            "protocol": self.flow_key.protocol,
            
            # Time
            "start_time": self.start_time,
            "last_time": self.last_time,
            "duration": duration,
            "duration_ms": duration_ms,
            
            # Volume
            "packet_count": self.packet_count,
            "byte_count": self.byte_count,
            "fwd_packets": self.fwd_packets,
            "fwd_bytes": self.fwd_bytes,
            "bwd_packets": self.bwd_packets,
            "bwd_bytes": self.bwd_bytes,
            
            # Rates
            "packet_rate": packet_rate,
            "byte_rate": byte_rate,
            
            # Overall packet sizes (legacy)
            "avg_packet_size": avg_pkt_size,
            "std_packet_size": std_pkt_size,
            "min_packet_size": min_pkt_size,
            "max_packet_size": max_pkt_size,
            
            # Overall inter-arrival times (legacy)
            "avg_iat": avg_iat,
            "std_iat": std_iat,
            "min_iat": min_iat,
            "max_iat": max_iat,
            
            # ML-specific features (matching FEATURE_COLUMNS)
            "packets_fwd": self.fwd_packets,
            "packets_bwd": self.bwd_packets,
            "bytes_fwd": self.fwd_bytes,
            "bytes_bwd": self.bwd_bytes,
            
            # IAT per direction (ms)
            "iat_fwd_mean": iat_fwd_mean,
            "iat_fwd_std": iat_fwd_std,
            "iat_bwd_mean": iat_bwd_mean,
            "iat_bwd_std": iat_bwd_std,
            
            # Packet length per direction
            "pkt_len_fwd_mean": pkt_len_fwd_mean,
            "pkt_len_fwd_std": pkt_len_fwd_std,
            "pkt_len_bwd_mean": pkt_len_bwd_mean,
            "pkt_len_bwd_std": pkt_len_bwd_std,
            
            # TCP flags per direction
            "tcp_syn_fwd": fwd_tcp["syn"],
            "tcp_ack_fwd": fwd_tcp["ack"],
            "tcp_fin_fwd": fwd_tcp["fin"],
            "tcp_rst_fwd": fwd_tcp["rst"],
            "tcp_psh_fwd": fwd_tcp["psh"],
            "tcp_syn_bwd": bwd_tcp["syn"],
            "tcp_ack_bwd": bwd_tcp["ack"],
            "tcp_fin_bwd": bwd_tcp["fin"],
            "tcp_rst_bwd": bwd_tcp["rst"],
            "tcp_psh_bwd": bwd_tcp["psh"],
            
            # Payload entropy per direction
            "payload_entropy_fwd_mean": payload_entropy_fwd_mean,
            "payload_entropy_bwd_mean": payload_entropy_bwd_mean,
            
            # Protocol & port encoding
            "protocol_encoded": protocol_encoded,
            "src_port_category": src_port_category,
            "dst_port_category": dst_port_category,
            
            # Legacy TCP flag ratios (overall)
            "syn_ratio": fwd_tcp["syn"] + bwd_tcp["syn"],
            "ack_ratio": fwd_tcp["ack"] + bwd_tcp["ack"],
            "fin_ratio": fwd_tcp["fin"] + bwd_tcp["fin"],
            "rst_ratio": fwd_tcp["rst"] + bwd_tcp["rst"],
            "psh_ratio": fwd_tcp["psh"] + bwd_tcp["psh"],
            "urg_ratio": 0,  # Not tracked separately
            
            # Legacy direction ratios
            "fwd_packet_ratio": fwd_pkt_ratio,
            "fwd_byte_ratio": fwd_byte_ratio,
            "fwd_avg_size": pkt_len_fwd_mean,
            "fwd_std_size": pkt_len_fwd_std,
            "bwd_avg_size": pkt_len_bwd_mean,
            "bwd_std_size": pkt_len_bwd_std,
            
            # Protocol distribution
            "protocol_distribution": dict(self.protocols),
            "tcp_flag_distribution": dict(self.fwd_tcp_flags) | dict(self.bwd_tcp_flags),
            
            # GeoIP (will be filled in later)
            "src_lat": getattr(self.src_geo, 'latitude', 0.0) if self.src_geo else 0.0,
            "src_lon": getattr(self.src_geo, 'longitude', 0.0) if self.src_geo else 0.0,
            "dst_lat": getattr(self.dst_geo, 'latitude', 0.0) if self.dst_geo else 0.0,
            "dst_lon": getattr(self.dst_geo, 'longitude', 0.0) if self.dst_geo else 0.0,
            "src_country": getattr(self.src_geo, 'country', 'Unknown') if self.src_geo else 'Unknown',
            "dst_country": getattr(self.dst_geo, 'country', 'Unknown') if self.dst_geo else 'Unknown',
        }


class FlowTracker:
    """Tracks network flows and extracts features."""
    
    def __init__(self, window_seconds: int = 60, max_flows: int = 10000):
        self.window_seconds = window_seconds
        self.max_flows = max_flows
        self.flows: dict[FlowKey, FlowFeatures] = {}
        self.flow_timestamps: dict[FlowKey, float] = {}
    
    def process_packet(self, pkt: Packet) -> Optional[FlowFeatures]:
        """Process a raw packet and update flow tracking."""
        try:
            # Extract basic packet info
            if IP not in pkt:
                return None
            
            ip_layer = pkt[IP]
            src_ip = ip_layer.src
            dst_ip = ip_layer.dst
            protocol_num = ip_layer.proto
            ttl = ip_layer.ttl
            length = len(pkt)
            
            # Determine protocol and ports
            protocol = "UNKNOWN"
            src_port = 0
            dst_port = 0
            tcp_flags = ""
            payload = b""
            
            if TCP in pkt:
                protocol = "TCP"
                tcp_layer = pkt[TCP]
                src_port = tcp_layer.sport
                dst_port = tcp_layer.dport
                tcp_flags = self._get_tcp_flags(tcp_layer.flags)
                if hasattr(tcp_layer, 'payload') and tcp_layer.payload:
                    payload = bytes(tcp_layer.payload)
            elif UDP in pkt:
                protocol = "UDP"
                udp_layer = pkt[UDP]
                src_port = udp_layer.sport
                dst_port = udp_layer.dport
                if hasattr(udp_layer, 'payload') and udp_layer.payload:
                    payload = bytes(udp_layer.payload)
            elif ICMP in pkt:
                protocol = "ICMP"
                src_port = 0
                dst_port = 0
            else:
                protocol = f"PROTO_{protocol_num}"
                src_port = 0
                dst_port = 0
            
            # Create packet info
            pkt_info = PacketInfo(
                timestamp=time.time(),
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                protocol=protocol,
                length=length,
                tcp_flags=tcp_flags,
                ttl=ttl,
                payload=payload
            )
            
            # Create flow key
            flow_key = FlowKey(src_ip, dst_ip, src_port, dst_port, protocol)
            rev_key = flow_key.reverse()
            
            # Determine direction
            is_forward = True
            if flow_key in self.flows:
                is_forward = True
            elif rev_key in self.flows:
                flow_key = rev_key
                is_forward = False
            else:
                # New flow
                if len(self.flows) >= settings.sniffer_packet_buffer_size:
                    self._evict_oldest()
                
                flow = FlowFeatures(
                    flow_key=flow_key,
                    start_time=time.time(),
                    last_time=time.time(),
                    first_packet_direction="forward"
                )
                self.flows[flow_key] = flow
                self.flow_timestamps[flow_key] = time.time()
                return flow
            
            # Update existing flow
            flow = self.flows[flow_key]
            flow.add_packet(pkt_info, is_forward)
            self.flow_timestamps[flow_key] = time.time()
            
            # Clean up expired flows
            self._cleanup_expired()
            
            return flow
            
        except Exception as e:
            # Log parsing errors for debugging
            import logging
            logging.getLogger(__name__).debug(f"Packet processing error: {e}")
            return None
    
    @staticmethod
    def _get_tcp_flags(flags) -> str:
        """Convert TCP flags to string representation."""
        flag_str = ""
        if flags & 0x02:  # SYN
            flag_str += "S"
        if flags & 0x10:  # ACK
            flag_str += "A"
        if flags & 0x01:  # FIN
            flag_str += "F"
        if flags & 0x04:  # RST
            flag_str += "R"
        if flags & 0x08:  # PSH
            flag_str += "P"
        if flags & 0x20:  # URG
            flag_str += "U"
        if flags & 0x40:  # ECE
            flag_str += "E"
        if flags & 0x80:  # CWR
            flag_str += "C"
        return flag_str
    
    def _evict_oldest(self) -> None:
        """Remove the oldest flow."""
        if self.flow_timestamps:
            oldest_key = min(self.flow_timestamps, key=self.flow_timestamps.get)
            self.flows.pop(oldest_key, None)
            self.flow_timestamps.pop(oldest_key, None)
    
    def _cleanup_expired(self) -> None:
        """Remove flows older than the window."""
        now = time.time()
        expired = [
            key for key, ts in self.flow_timestamps.items()
            if now - ts > self.window_seconds
        ]
        for key in expired:
            self.flows.pop(key, None)
            self.flow_timestamps.pop(key, None)
    
    def get_all_features(self) -> list[dict]:
        """Get computed features for all active flows."""
        features = []
        for flow in self.flows.values():
            if flow.packet_count >= settings.feature_min_packets:
                features.append(flow.compute_features())
        return features
    
    def get_flow_count(self) -> int:
        """Get current number of tracked flows."""
        return len(self.flows)


class PacketProcessor:
    """High-level packet processing pipeline."""
    
    def __init__(self):
        self.flow_tracker = FlowTracker(
            window_seconds=settings.feature_window_seconds,
            max_flows=settings.sniffer_packet_buffer_size
        )
        self.packet_count = 0
        self.feature_count = 0
    
    async def process_packet(self, pkt: Packet) -> Optional[dict]:
        """Process a single packet through the pipeline."""
        self.packet_count += 1
        
        # Extract flow features
        flow = self.flow_tracker.process_packet(pkt)
        if not flow:
            return None
        
        # Compute features if enough packets
        if flow.packet_count >= settings.feature_min_packets:
            self.feature_count += 1
            features = flow.compute_features()
            
            # Enrich with GeoIP
            src_geo = await get_location(flow.flow_key.src_ip)
            dst_geo = await get_location(flow.flow_key.dst_ip)
            
            if src_geo:
                features["src_lat"] = src_geo.latitude
                features["src_lon"] = src_geo.longitude
                features["src_country"] = src_geo.country
                features["src_city"] = src_geo.city
            
            if dst_geo:
                features["dst_lat"] = dst_geo.latitude
                features["dst_lon"] = dst_geo.longitude
                features["dst_country"] = dst_geo.country
                features["dst_city"] = dst_geo.city
            
            return features
        
        return None
    
    def get_stats(self) -> dict:
        """Get processing statistics."""
        return {
            "total_packets": self.packet_count,
            "total_features": self.feature_count,
            "active_flows": self.flow_tracker.get_flow_count()
        }