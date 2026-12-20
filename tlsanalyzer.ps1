$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
python "$scriptDir\tlsanalyzer.py" @args
