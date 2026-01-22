// NullSec LogWipe - Advanced Log Analysis & Manipulation
// Language: Scala
// Author: bad-antics
// License: NullSec Proprietary

import scala.io.Source
import scala.util.{Try, Success, Failure}
import scala.collection.mutable
import java.io.{File, FileWriter, RandomAccessFile, PrintWriter}
import java.nio.file.{Files, Paths, StandardCopyOption}
import java.time.{LocalDateTime, ZonedDateTime}
import java.time.format.DateTimeFormatter
import java.util.regex.Pattern

object LogWipe {
  val VERSION = "1.0.0"
  
  val BANNER = """
    ███▄    █  █    ██  ██▓     ██▓      ██████ ▓█████  ▄████▄  
    ██ ▀█   █  ██  ▓██▒▓██▒    ▓██▒    ▒██    ▒ ▓█   ▀ ▒██▀ ▀█  
   ▓██  ▀█ ██▒▓██  ▒██░▒██░    ▒██░    ░ ▓██▄   ▒███   ▒▓█    ▄ 
   ▓██▒  ▐▌██▒▓▓█  ░██░▒██░    ▒██░      ▒   ██▒▒▓█  ▄ ▒▓▓▄ ▄██▒
   ▒██░   ▓██░▒▒█████▓ ░██████▒░██████▒▒██████▒▒░▒████▒▒ ▓███▀ ░
   ▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄▄
   █░░░░░░░░░░░░░░░░ L O G W I P E ░░░░░░░░░░░░░░░░░░░░░░░░░░░█
   ▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀▀
                       bad-antics v""" + VERSION

  // Log entry patterns
  val SYSLOG_PATTERN = """(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)""".r
  val AUTH_PATTERN = """(\w{3}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2})\s+(\S+)\s+(\S+?)(?:\[(\d+)\])?:\s+(.*)""".r
  val APACHE_PATTERN = """(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]+)"\s+(\d+)\s+(\d+)""".r
  val IP_PATTERN = """\b(?:\d{1,3}\.){3}\d{1,3}\b""".r

  case class LogEntry(
    timestamp: String,
    host: String,
    service: String,
    pid: Option[Int],
    message: String,
    rawLine: String,
    lineNumber: Int
  )

  case class LogStats(
    totalLines: Int,
    uniqueHosts: Set[String],
    uniqueServices: Set[String],
    uniqueIPs: Set[String],
    timeRange: Option[(String, String)]
  )

  // Parse command line arguments
  case class Config(
    command: String = "",
    logFile: String = "",
    pattern: String = "",
    ip: String = "",
    user: String = "",
    service: String = "",
    startTime: String = "",
    endTime: String = "",
    output: String = "",
    dryRun: Boolean = false,
    verbose: Boolean = false
  )

  def parseArgs(args: Array[String]): Config = {
    var config = Config()
    var i = 0
    
    if (args.length > 0) {
      config = config.copy(command = args(0))
      i = 1
    }
    
    while (i < args.length) {
      args(i) match {
        case "-f" | "--file" if i + 1 < args.length =>
          config = config.copy(logFile = args(i + 1))
          i += 2
        case "-p" | "--pattern" if i + 1 < args.length =>
          config = config.copy(pattern = args(i + 1))
          i += 2
        case "--ip" if i + 1 < args.length =>
          config = config.copy(ip = args(i + 1))
          i += 2
        case "--user" if i + 1 < args.length =>
          config = config.copy(user = args(i + 1))
          i += 2
        case "--service" if i + 1 < args.length =>
          config = config.copy(service = args(i + 1))
          i += 2
        case "--start" if i + 1 < args.length =>
          config = config.copy(startTime = args(i + 1))
          i += 2
        case "--end" if i + 1 < args.length =>
          config = config.copy(endTime = args(i + 1))
          i += 2
        case "-o" | "--output" if i + 1 < args.length =>
          config = config.copy(output = args(i + 1))
          i += 2
        case "--dry-run" =>
          config = config.copy(dryRun = true)
          i += 1
        case "-v" | "--verbose" =>
          config = config.copy(verbose = true)
          i += 1
        case _ =>
          i += 1
      }
    }
    
    config
  }

  // Parse log file into entries
  def parseLogFile(filePath: String): Seq[LogEntry] = {
    Try(Source.fromFile(filePath)) match {
      case Success(source) =>
        val entries = source.getLines().zipWithIndex.flatMap { case (line, idx) =>
          parseLine(line, idx + 1)
        }.toSeq
        source.close()
        entries
      case Failure(e) =>
        println(s"[!] Error reading file: ${e.getMessage}")
        Seq.empty
    }
  }

  def parseLine(line: String, lineNum: Int): Option[LogEntry] = {
    line match {
      case SYSLOG_PATTERN(timestamp, host, service, pid, message) =>
        Some(LogEntry(timestamp, host, service, Option(pid).map(_.toInt), message, line, lineNum))
      case APACHE_PATTERN(ip, _, _, timestamp, request, status, size) =>
        Some(LogEntry(timestamp, ip, "apache", None, s"$request -> $status ($size bytes)", line, lineNum))
      case _ if line.trim.nonEmpty =>
        // Generic fallback
        Some(LogEntry("", "", "unknown", None, line, line, lineNum))
      case _ =>
        None
    }
  }

  // Analyze log file
  def analyzeLog(config: Config): Unit = {
    if (config.logFile.isEmpty) {
      println("[!] Log file required (-f)")
      return
    }

    println(s"[*] Analyzing: ${config.logFile}")
    
    val entries = parseLogFile(config.logFile)
    
    if (entries.isEmpty) {
      println("[!] No entries found or file is empty")
      return
    }

    val stats = LogStats(
      totalLines = entries.size,
      uniqueHosts = entries.map(_.host).filter(_.nonEmpty).toSet,
      uniqueServices = entries.map(_.service).filter(_.nonEmpty).toSet,
      uniqueIPs = entries.flatMap(e => IP_PATTERN.findAllIn(e.rawLine)).toSet,
      timeRange = if (entries.nonEmpty) 
        Some((entries.head.timestamp, entries.last.timestamp)) 
      else None
    )

    println("\n" + "─" * 60)
    println("  LOG ANALYSIS REPORT")
    println("─" * 60)
    println(s"  File:          ${config.logFile}")
    println(s"  Total Lines:   ${stats.totalLines}")
    println(s"  Unique Hosts:  ${stats.uniqueHosts.size}")
    println(s"  Unique IPs:    ${stats.uniqueIPs.size}")
    println(s"  Services:      ${stats.uniqueServices.size}")
    stats.timeRange.foreach { case (start, end) =>
      println(s"  Time Range:    $start -> $end")
    }
    println("─" * 60)

    // Top services
    val serviceCounts = entries.groupBy(_.service).mapValues(_.size).toSeq.sortBy(-_._2).take(10)
    println("\n  Top Services:")
    serviceCounts.foreach { case (svc, count) =>
      println(f"    $svc%-20s $count%d")
    }

    // Top IPs
    val ipCounts = entries.flatMap(e => IP_PATTERN.findAllIn(e.rawLine))
      .groupBy(identity).mapValues(_.size).toSeq.sortBy(-_._2).take(10)
    
    if (ipCounts.nonEmpty) {
      println("\n  Top IP Addresses:")
      ipCounts.foreach { case (ip, count) =>
        println(f"    $ip%-20s $count%d")
      }
    }

    println("─" * 60)
  }

  // Search log file
  def searchLog(config: Config): Unit = {
    if (config.logFile.isEmpty) {
      println("[!] Log file required (-f)")
      return
    }
    if (config.pattern.isEmpty && config.ip.isEmpty && config.user.isEmpty) {
      println("[!] Search pattern required (-p, --ip, or --user)")
      return
    }

    println(s"[*] Searching: ${config.logFile}")
    
    val entries = parseLogFile(config.logFile)
    
    val pattern = if (config.pattern.nonEmpty) config.pattern
                  else if (config.ip.nonEmpty) config.ip
                  else config.user
    
    val regex = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)
    
    val matches = entries.filter(e => regex.matcher(e.rawLine).find())
    
    println(s"[*] Found ${matches.size} matching entries\n")
    
    matches.foreach { entry =>
      println(s"[${entry.lineNumber}] ${entry.rawLine}")
    }

    // Save to file if output specified
    if (config.output.nonEmpty) {
      val writer = new PrintWriter(new File(config.output))
      matches.foreach(e => writer.println(e.rawLine))
      writer.close()
      println(s"\n[+] Results saved to: ${config.output}")
    }
  }

  // Wipe log entries
  def wipeLog(config: Config): Unit = {
    if (config.logFile.isEmpty) {
      println("[!] Log file required (-f)")
      return
    }
    if (config.pattern.isEmpty && config.ip.isEmpty && config.user.isEmpty && config.service.isEmpty) {
      println("[!] Filter pattern required (--ip, --user, --service, or -p)")
      return
    }

    println(s"[*] Processing: ${config.logFile}")
    
    val entries = parseLogFile(config.logFile)
    val originalCount = entries.size

    // Build filter
    val pattern = Seq(
      if (config.ip.nonEmpty) Some(config.ip) else None,
      if (config.user.nonEmpty) Some(config.user) else None,
      if (config.service.nonEmpty) Some(config.service) else None,
      if (config.pattern.nonEmpty) Some(config.pattern) else None
    ).flatten.mkString("|")

    val regex = Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)
    
    val (removed, kept) = entries.partition(e => regex.matcher(e.rawLine).find())

    println(s"[*] Original entries: $originalCount")
    println(s"[*] Entries to remove: ${removed.size}")
    println(s"[*] Entries to keep: ${kept.size}")

    if (config.dryRun) {
      println("\n[*] DRY RUN - No changes made")
      println("[*] Lines that would be removed:")
      removed.take(10).foreach(e => println(s"    [${e.lineNumber}] ${e.rawLine.take(80)}"))
      if (removed.size > 10) {
        println(s"    ... and ${removed.size - 10} more")
      }
      return
    }

    if (removed.isEmpty) {
      println("[*] No matching entries found")
      return
    }

    // Create backup
    val backupPath = config.logFile + ".bak"
    Files.copy(Paths.get(config.logFile), Paths.get(backupPath), StandardCopyOption.REPLACE_EXISTING)
    println(s"[*] Backup created: $backupPath")

    // Write filtered log
    val writer = new PrintWriter(new File(config.logFile))
    kept.foreach(e => writer.println(e.rawLine))
    writer.close()

    println(s"[+] Removed ${removed.size} entries")
    println(s"[+] Log file updated: ${config.logFile}")
  }

  // Wipe binary logs (wtmp, utmp, lastlog, btmp)
  def wipeBinaryLogs(config: Config): Unit = {
    println("[*] Binary log wipe mode")
    
    val binaryLogs = Seq(
      "/var/log/wtmp",
      "/var/log/utmp", 
      "/var/run/utmp",
      "/var/log/btmp",
      "/var/log/lastlog"
    )

    // Check which exist
    val existingLogs = binaryLogs.filter(f => new File(f).exists())
    
    println(s"[*] Found ${existingLogs.size} binary log files:")
    existingLogs.foreach(f => println(s"    - $f"))

    if (config.dryRun) {
      println("\n[*] DRY RUN - Would process these files")
      return
    }

    // For binary logs, we'd typically:
    // 1. Parse the binary format (utmp struct)
    // 2. Filter entries
    // 3. Rewrite the file
    
    // Simplified: Clear or truncate
    existingLogs.foreach { logPath =>
      Try {
        if (config.user.nonEmpty) {
          println(s"[*] Filtering user '${config.user}' from $logPath")
          // Would need binary parsing here
          // For now, just report
          println(s"[!] Binary filtering requires utmp parsing (use utmpdump/utmpset)")
        } else {
          // Truncate
          val raf = new RandomAccessFile(logPath, "rw")
          raf.setLength(0)
          raf.close()
          println(s"[+] Truncated: $logPath")
        }
      } match {
        case Success(_) => ()
        case Failure(e) => println(s"[!] Error processing $logPath: ${e.getMessage}")
      }
    }
  }

  // Clear shell history
  def clearHistory(config: Config): Unit = {
    println("[*] Clearing shell history")
    
    val homeDir = System.getenv("HOME")
    val histFiles = Seq(
      s"$homeDir/.bash_history",
      s"$homeDir/.zsh_history",
      s"$homeDir/.history",
      s"$homeDir/.sh_history"
    )

    val existing = histFiles.filter(f => new File(f).exists())
    
    if (config.dryRun) {
      println("[*] DRY RUN - Would clear:")
      existing.foreach(f => println(s"    - $f"))
      return
    }

    existing.foreach { histFile =>
      Try {
        val writer = new PrintWriter(new File(histFile))
        writer.close()
        println(s"[+] Cleared: $histFile")
      }
    }

    // Also clear in-memory history
    println("[*] Note: Run 'history -c' to clear in-memory history")
  }

  def printUsage(): Unit = {
    println("""
USAGE:
    logwipe <command> [options]

COMMANDS:
    analyze     Analyze log file structure and statistics
    search      Search for entries matching pattern
    wipe        Remove matching entries from log
    wipe-bin    Process binary logs (wtmp, utmp, lastlog)
    clear-hist  Clear shell history files

OPTIONS:
    -f, --file      Log file path
    -p, --pattern   Search pattern (regex)
    --ip            Filter by IP address
    --user          Filter by username
    --service       Filter by service name
    --start         Start time filter
    --end           End time filter
    -o, --output    Output file for search results
    --dry-run       Show what would be done without making changes
    -v, --verbose   Verbose output

EXAMPLES:
    logwipe analyze -f /var/log/auth.log
    logwipe search -f /var/log/syslog -p "192.168.1.100"
    logwipe wipe -f /var/log/auth.log --ip 10.0.0.50 --dry-run
    logwipe wipe-bin --user hacker
    logwipe clear-hist
""")
  }

  def main(args: Array[String]): Unit = {
    println(BANNER)
    
    if (args.isEmpty) {
      printUsage()
      return
    }

    val config = parseArgs(args)

    config.command match {
      case "analyze" => analyzeLog(config)
      case "search" => searchLog(config)
      case "wipe" => wipeLog(config)
      case "wipe-bin" => wipeBinaryLogs(config)
      case "clear-hist" => clearHistory(config)
      case "help" | "-h" | "--help" => printUsage()
      case cmd => 
        println(s"[!] Unknown command: $cmd")
        printUsage()
    }
  }
}

// Run
LogWipe.main(args)
