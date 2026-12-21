#!/usr/bin/env bash
# Checks GameRoute against the real Netty versions that Minecraft uses: patches the JAR, lets Java verify the class, opens
# a connection the way Minecraft does, and expects it to arrive at the gateway. Needs a JDK, curl and the built tests.
set -euo pipefail
tests="${1:?path of TokenVault.Tests.dll}"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
cat > "$work/Main.java" <<'JAVA'
import io.netty.bootstrap.Bootstrap;
import io.netty.channel.*;
import io.netty.channel.nio.NioEventLoopGroup;
import io.netty.channel.socket.nio.NioSocketChannel;
import java.net.*;

public class Main {
    public static void main(String[] args) throws Exception {
        ServerSocket gateway = new ServerSocket(Integer.parseInt(args[0]), 1, InetAddress.getByName("127.0.0.1"));
        gateway.setSoTimeout(10000);
        NioEventLoopGroup group = new NioEventLoopGroup(1);
        // 192.0.2.1 is reserved for documentation: nothing answers there.
        ChannelFuture future = new Bootstrap().group(group).channel(NioSocketChannel.class)
            .handler(new ChannelInitializer<Channel>() { protected void initChannel(Channel c) { } })
            .connect(InetAddress.getByName("192.0.2.1"), 25565).syncUninterruptibly();
        gateway.accept().close();
        System.out.println("arrived at " + future.channel().remoteAddress());
        group.shutdownGracefully(0, 1, java.util.concurrent.TimeUnit.SECONDS);
    }
}
JAVA
fetch() { curl -fsSL --retry 3 -o "$2/$1-$3.jar" "https://repo1.maven.org/maven2/io/netty/$1/$3/$1-$3.jar"; }
port=51230
for version in 4.0.23.Final 4.1.9.Final 4.1.82.Final 4.1.118.Final 4.2.7.Final 4.2.15.Final; do
    dir="$work/$version"; mkdir -p "$dir/lib" "$dir/run" "$dir/classes"
    case "$version" in
        4.0.*|4.1.9.*) main=netty-all; fetch netty-all "$dir/lib" "$version" ;; # Minecraft 1.8 to 1.18 load one big JAR
        *) main=netty-transport; for part in netty-transport netty-common netty-buffer netty-resolver; do fetch "$part" "$dir/lib" "$version"; done ;;
    esac
    port=$((port + 1))
    patched="$(dotnet "$tests" --route-fixture "$dir/lib/$main-$version.jar" "$dir/run" "$port")"
    rm "$dir/lib/$main-$version.jar"
    javac -nowarn -d "$dir/classes" -cp "$patched:$dir/lib/*" "$work/Main.java" 2> "$dir/javac.log" || { cat "$dir/javac.log"; exit 1; }
    echo "Netty $version: $(java -Xverify:all -cp "$patched:$dir/lib/*:$dir/classes" Main "$port" 2>&1 | grep -E 'arrived at .*127\.0\.0\.1:'"$port")"
done
