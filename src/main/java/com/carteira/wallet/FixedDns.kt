package com.carteira.wallet

import okhttp3.Dns
import java.net.InetAddress

object FixedDns : Dns {
    override fun lookup(hostname: String): List<InetAddress> = Dns.SYSTEM.lookup(hostname)
}
